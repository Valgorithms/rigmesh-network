<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Tests;

use PHPUnit\Framework\TestCase;
use React\Dns\Model\Message;
use React\Dns\Resolver\ResolverInterface as ReactDnsResolverInterface;
use React\EventLoop\StreamSelectLoop;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use React\Socket\SocketServer;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Network\Dns\ReactAsyncDnsResolver;
use Valgorithms\Rigmesh\Network\Dns\StaticDnsResolver;
use Valgorithms\Rigmesh\Network\Failover\ExitNodePool;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\Failover\PathConnector;
use Valgorithms\Rigmesh\Network\Limiter\TokenBucketLimiter;
use Valgorithms\Rigmesh\Network\Profile\NetworkConditionDetector;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;

use function React\Promise\reject;
use function React\Promise\resolve;

final class ProfileAndFailoverTest extends TestCase
{
    public function testNetworkConditionDetectorAdaptsToPublicNetworksAndCellular(): void
    {
        $strict = NetworkConditionDetector::recommend(['udp_blocked' => true]);
        self::assertSame(TrafficProfile::StrictFirewall, $strict->profile);
        self::assertTrue($strict->requireOuterTls);
        self::assertSame(512, $strict->paddingBucketBytes);
        self::assertSame(15, $strict->keepaliveSeconds);

        $wifi = NetworkConditionDetector::recommend(['untrusted_public_wifi' => true]);
        self::assertSame(TrafficProfile::PublicWifi, $wifi->profile);
        self::assertTrue($wifi->requireOuterTls);
        self::assertSame(256, $wifi->paddingBucketBytes);

        $cell = NetworkConditionDetector::recommend(['on_metered_network' => true]);
        self::assertSame(TrafficProfile::CellularMetered, $cell->profile);
        self::assertSame(0, $cell->paddingBucketBytes);
        self::assertSame(1_200, $cell->maxChunkBytes);

        $lan = NetworkConditionDetector::recommend(['network_scope' => NetworkScope::Lan]);
        self::assertSame(TrafficProfile::DirectLan, $lan->profile);
        self::assertFalse($lan->requireOuterTls);
        self::assertSame(65_536, $lan->maxChunkBytes);
    }

    public function testExitNodePoolCircuitBreakerFailoverHysteresisAndMeteredPenalty(): void
    {
        $pool = new ExitNodePool(
            failureThreshold: 2,
            circuitCooldownSeconds: 20.0,
            switchHysteresisSeconds: 5.0,
        );

        $pool->registerPeer('home-pc', [
            new PathCandidate(NetworkPathKind::DirectLanTcp, '127.0.0.1:4001', priority: 100),
            new PathCandidate(NetworkPathKind::TlsTcp, '127.0.0.1:4443', priority: 80),
        ], priority: 100, onBattery: false, onMetered: false);

        $pool->registerPeer('android-5g', [
            new PathCandidate(NetworkPathKind::TlsTcp, '127.0.0.1:5443', priority: 90),
        ], priority: 100, onBattery: true, onMetered: true);

        // Non-metered AC home-pc wins over metered battery android-5g.
        self::assertSame('home-pc', $pool->selectPeer(now: 100.0));

        // Under StrictFirewall profile, TlsTcp is ordered ahead of DirectLanTcp.
        $ordered = $pool->orderedCandidatesFor('home-pc', TrafficProfile::StrictFirewall);
        self::assertSame(NetworkPathKind::TlsTcp, $ordered[0]->kind);

        // 2 consecutive failures trip home-pc circuit breaker and fail over to android-5g.
        self::assertFalse($pool->recordFailure('home-pc', 'timeout', now: 101.0));
        self::assertTrue($pool->recordFailure('home-pc', 'timeout', now: 102.0));
        self::assertTrue($pool->isCircuitOpen('home-pc', now: 103.0));
        self::assertSame('android-5g', $pool->activePeerId());
        self::assertSame(1, $pool->failoverCount());

        // After circuit cooldown expires (102 + 20 = 122), home-pc is eligible again.
        self::assertFalse($pool->isCircuitOpen('home-pc', now: 123.0));
        self::assertSame('home-pc', $pool->selectPeer(now: 123.0));
        self::assertSame(2, $pool->failoverCount());
    }

    public function testTokenBucketLimiterPacesAboveCapWithoutBlocking(): void
    {
        // 800 kbps = 100,000 bytes/sec, burst 25,000 bytes (0.25s).
        $limiter = new TokenBucketLimiter(maxBitrateKbps: 800, burstSeconds: 0.25, nowSeconds: 10.0);
        self::assertSame(0.0, $limiter->consume(20_000, nowSeconds: 10.0));
        $delay = $limiter->consume(15_000, nowSeconds: 10.0);
        // 5,000 left -> 10,000 deficit / 100,000 Bps = 0.1s delay.
        self::assertEqualsWithDelta(0.1, $delay, 0.001);
        // After 0.25s refill, burst is replenished.
        self::assertSame(0.0, $limiter->consume(20_000, nowSeconds: 10.25));
    }

    public function testPathConnectorEnforcesPerCandidateTimeoutAndSanitizesFailoverReasons(): void
    {
        $loop = new StreamSelectLoop();
        $target = new SocketServer('127.0.0.1:0', [], $loop);
        $targetAddr = (string) $target->getAddress();
        $real = new Connector(['dns' => false, 'timeout' => 3.0], $loop);

        $cancelled = false;
        $stubConnector = new class($real, $targetAddr, $cancelled) implements ConnectorInterface {
            public function __construct(
                private readonly Connector $real,
                private readonly string $liveAddr,
                public bool &$cancelled,
            ) {
            }

            public function connect($uri): PromiseInterface
            {
                if ($uri === 'tcp://198.51.100.10:443') {
                    // Simulate blackholed captive portal SYN drop that never responds.
                    $d = new Deferred(function (): void {
                        $this->cancelled = true;
                    });

                    return $d->promise();
                }
                if ($uri === 'tcp://198.51.100.11:443') {
                    return reject(new RuntimeException('Refused connection to 192.168.42.99:443'));
                }

                return $this->real->connect($this->liveAddr);
            }
        };

        $pathConnector = new PathConnector($loop, $stubConnector);
        $connected = null;
        $timer = $loop->addTimer(3.0, static fn () => $loop->stop());

        $pathConnector->connectWithFallback([
            new PathCandidate(NetworkPathKind::DirectWanTcp, '198.51.100.10:443', priority: 100, timeoutSeconds: 0.15),
            new PathCandidate(NetworkPathKind::DirectLanTcp, '198.51.100.11:443', priority: 90, timeoutSeconds: 0.5),
            new PathCandidate(NetworkPathKind::BlindRelayTcp, $targetAddr, priority: 50, timeoutSeconds: 1.0),
        ])->then(static function (array $res) use (&$connected, $loop): void {
            $connected = $res;
            $res['connection']->close();
            $loop->stop();
        });

        $loop->run();
        $loop->cancelTimer($timer);
        $target->close();

        self::assertNotNull($connected);
        self::assertTrue($cancelled, 'Blackholed candidate dial must be cancelled on timeout.');
        self::assertSame(NetworkPathKind::BlindRelayTcp, $connected['candidate']->kind);
        self::assertSame(3, $connected['attempts']);

        // Verify failure reasons recorded in ExitNodePool are privacy-sanitized.
        $pool = new ExitNodePool(failureThreshold: 1);
        $pool->registerPeer('p1', [new PathCandidate(NetworkPathKind::DirectLanTcp, '127.0.0.1:1')]);
        $pool->registerPeer('p2', [new PathCandidate(NetworkPathKind::DirectLanTcp, '127.0.0.1:2')]);
        $pool->selectPeer(now: 10.0);
        $pool->recordFailure('p1', 'Connection to 192.168.1.77:9000 failed', now: 11.0);
        $summary = $pool->summary(now: 11.0);
        self::assertNotEmpty($summary['history']);
        self::assertStringNotContainsString('192.168.1.77', $summary['history'][0]['reason']);

        // Also verify all-failed error string sanitizes raw IP literals.
        $errMsg = null;
        $pathConnector->connectWithFallback([
            new PathCandidate(NetworkPathKind::DirectLanTcp, '198.51.100.11:443', timeoutSeconds: 0.5),
        ])->then(
            null,
            static function (Throwable $e) use (&$errMsg): void {
                $errMsg = $e->getMessage();
            },
        );
        self::assertNotNull($errMsg);
        self::assertStringNotContainsString('192.168.42.99', $errMsg);
    }

    public function testReactAsyncDnsResolverCombinesRecordsCancelsOnTimeoutAndPathConnectorResolvesHostname(): void
    {
        $loop = new StreamSelectLoop();

        $cancelledCount = 0;
        $stubReactDns = new class($cancelledCount) implements ReactDnsResolverInterface {
            public function __construct(public int &$cancelledCount)
            {
            }

            public function resolve($domain): PromiseInterface
            {
                return reject(new RuntimeException('Unused'));
            }

            public function resolveAll($domain, $type): PromiseInterface
            {
                if ($domain === 'dual.example') {
                    return $type === Message::TYPE_A
                        ? resolve(['93.184.216.34'])
                        : resolve(['2606:4700:4700::1111']);
                }
                if ($domain === 'blackhole.example') {
                    $d = new Deferred(function (): void {
                        $this->cancelledCount++;
                    });

                    return $d->promise();
                }

                return reject(new RuntimeException('NXDOMAIN'));
            }
        };

        $asyncDns = new ReactAsyncDnsResolver($loop, $stubReactDns, timeoutSeconds: 0.12);

        // Literal IP bypasses inner resolver synchronously.
        $litRes = null;
        $asyncDns->resolve('::ffff:127.0.0.1')->then(static function (array $ips) use (&$litRes): void {
            $litRes = $ips;
        });
        self::assertSame(['127.0.0.1'], $litRes);

        // Dual-stack A + AAAA resolution merges both record families.
        $dualRes = null;
        $asyncDns->resolve('dual.example')->then(static function (array $ips) use (&$dualRes): void {
            $dualRes = $ips;
        });
        self::assertSame(['93.184.216.34', '2606:4700:4700::1111'], $dualRes);

        // Blackholed DNS query times out cleanly and cancels both pending A/AAAA lookups.
        $timeoutErr = null;
        $guard = $loop->addTimer(2.0, static fn () => $loop->stop());
        $asyncDns->resolve('blackhole.example')->then(
            null,
            static function (Throwable $e) use (&$timeoutErr, $loop): void {
                $timeoutErr = $e->getMessage();
                $loop->stop();
            },
        );
        $loop->run();
        $loop->cancelTimer($guard);
        self::assertNotNull($timeoutErr);
        self::assertStringContainsString('timed out', strtolower($timeoutErr));
        self::assertSame(2, $cancelledCount);

        // PathConnector resolves hostname candidates using its injected async DnsResolverInterface.
        $target = new SocketServer('127.0.0.1:0', [], $loop);
        $targetPort = (int) parse_url((string) $target->getAddress(), PHP_URL_PORT);
        $staticDns = new StaticDnsResolver(['relay.example' => ['127.0.0.1']]);
        $hostConnector = new PathConnector($loop, null, $staticDns);

        $connected = null;
        $guard2 = $loop->addTimer(2.0, static fn () => $loop->stop());
        $hostConnector->connectWithFallback([
            new PathCandidate(NetworkPathKind::BlindRelayTcp, "relay.example:{$targetPort}", timeoutSeconds: 1.0),
        ])->then(static function (array $res) use (&$connected, $loop): void {
            $connected = $res;
            $res['connection']->close();
            $loop->stop();
        });
        $loop->run();
        $loop->cancelTimer($guard2);
        $target->close();

        self::assertNotNull($connected);
        self::assertSame(NetworkPathKind::BlindRelayTcp, $connected['candidate']->kind);
    }
}
