<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use React\Socket\SocketServer;
use Valgorithms\Rigmesh\Network\Dns\StaticDnsResolver;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\NetworkClient;
use Valgorithms\Rigmesh\Network\NetworkServer;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\ProxyProtocol;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;

final class NetworkIntegrationTest extends TestCase
{
    public function testMultiplexedLoopbackNamedRouteTlsFallbackAndRekey(): void
    {
        $loop = new StreamSelectLoop();
        $echo = new SocketServer('127.0.0.1:0', [], $loop);
        $echoPort = (int) parse_url((string) $echo->getAddress(), PHP_URL_PORT);
        $echo->on('connection', static function (ConnectionInterface $conn): void {
            $conn->on('data', static function (string $d) use ($conn): void {
                $conn->write($d);
            });
        });

        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'laptop', [
            CapabilityScope::NetObserve,
            CapabilityScope::NetTunnelLoopback,
            CapabilityScope::NetLanForward,
        ]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'home-pc', [CapabilityScope::NetObserve]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetTunnelLoopback, CapabilityScope::NetLanForward],
            allowedTunnelPorts: [$echoPort],
            allowedLanTargets: ["127.0.0.1:{$echoPort}"],
        );

        $server = new NetworkServer(
            identity: $serverId,
            trustStore: $serverTrust,
            policy: $policy,
            loop: $loop,
            defaultProfile: TrafficProfile::PublicWifi,
        );
        // Listen ONLY on TLS to prove fallback from a dead plain TCP candidate to outer TLS 1.3!
        $tlsAddr = $server->listenTls('127.0.0.1:0');
        $server->registerRoute('printer-mock', 'Office Printer', NetworkRouteKind::LanForward, '127.0.0.1', $echoPort);

        $client = new NetworkClient($clientId, $clientTrust, $loop);
        $client->registerPeer($serverId->peerId, [
            new PathCandidate(NetworkPathKind::DirectLanTcp, '127.0.0.1:1', priority: 100), // Dead port -> must fall back
            new PathCandidate(NetworkPathKind::TlsTcp, $tlsAddr, priority: 90, tlsServerName: 'rigmesh.local'),
        ]);

        $fwd = $client->openPortForward(
            peerId: $serverId->peerId,
            localPort: 0,
            kind: NetworkRouteKind::LanForward,
            routeId: 'printer-mock',
            profile: TrafficProfile::PublicWifi,
        );

        // Open 2 concurrent connections over the single multiplexed TLS+AEAD session (>64 KB each).
        $payloadA = str_repeat('STREAM-A-', 9_000);
        $payloadB = str_repeat('STREAM-B-', 9_000);
        $recvA = '';
        $recvB = '';
        $done = 0;

        $timer = $loop->addTimer(8.0, static fn () => $loop->stop());
        $connector = new Connector(['dns' => false, 'timeout' => 5.0], $loop);

        $connector->connect('127.0.0.1:' . $fwd->localPort)->then(
            static function (ConnectionInterface $conn) use ($payloadA, &$recvA, &$done, $loop): void {
                $conn->on('data', static function (string $c) use (&$recvA, $payloadA, $conn, &$done, $loop): void {
                    $recvA .= $c;
                    if (strlen($recvA) >= strlen($payloadA)) {
                        $conn->close();
                        if (++$done >= 2) {
                            $loop->stop();
                        }
                    }
                });
                $conn->write($payloadA);
            },
        );
        $connector->connect('127.0.0.1:' . $fwd->localPort)->then(
            static function (ConnectionInterface $conn) use ($payloadB, &$recvB, &$done, $loop): void {
                $conn->on('data', static function (string $c) use (&$recvB, $payloadB, $conn, &$done, $loop): void {
                    $recvB .= $c;
                    if (strlen($recvB) >= strlen($payloadB)) {
                        $conn->close();
                        if (++$done >= 2) {
                            $loop->stop();
                        }
                    }
                });
                $conn->write($payloadB);
            },
        );

        $loop->run();
        $loop->cancelTimer($timer);

        self::assertSame($payloadA, $recvA);
        self::assertSame($payloadB, $recvB);
        self::assertSame(1, $server->activePeers()); // Both streams multiplexed over 1 peer connection!

        $sess = $client->sessionFor($serverId->peerId);
        self::assertNotNull($sess);
        self::assertSame(NetworkPathKind::TlsTcp, $sess->activePathKind());
        self::assertSame(256, $sess->activePaddingBucketBytes());

        // Trigger live session rekey and confirm post-rekey stream still works cleanly.
        $sess->triggerRekey();
        $rekeyReply = '';
        $timer2 = $loop->addTimer(5.0, static fn () => $loop->stop());
        $loop->addTimer(0.1, static function () use ($connector, $fwd, &$rekeyReply, $loop): void {
            $connector->connect('127.0.0.1:' . $fwd->localPort)->then(
                static function (ConnectionInterface $conn) use (&$rekeyReply, $loop): void {
                    $conn->on('data', static function (string $c) use (&$rekeyReply, $conn, $loop): void {
                        $rekeyReply .= $c;
                        if ($rekeyReply === 'post-rekey-ok') {
                            $conn->close();
                            $loop->stop();
                        }
                    });
                    $conn->write('post-rekey-ok');
                },
            );
        });
        $loop->run();
        $loop->cancelTimer($timer2);
        self::assertSame('post-rekey-ok', $rekeyReply);
        self::assertGreaterThanOrEqual(1, $sess->rekeyEpoch());

        $client->closeAll();
        $server->close();
        $echo->close();
    }

    public function testSocks5AndHttpConnectProxyWithSsrfDefenseAndExitFailover(): void
    {
        $loop = new StreamSelectLoop();
        $mockPublicServer = new SocketServer('127.0.0.1:0', [], $loop);
        $mockPublicPort = (int) parse_url((string) $mockPublicServer->getAddress(), PHP_URL_PORT);
        $mockPublicServer->on('connection', static function (ConnectionInterface $conn): void {
            $conn->on('data', static function (string $d) use ($conn): void {
                $conn->write('EXIT-OK:' . $d);
            });
        });

        // Custom dialer that intercepts public test IP 93.184.216.34:443 -> local mock server (100% offline!).
        $realConnector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);
        $mockPublicDialer = new class($realConnector, $mockPublicPort) implements ConnectorInterface {
            public int $privateDialAttempts = 0;

            public function __construct(
                private readonly Connector $inner,
                private readonly int $localMockPort,
            ) {
            }

            public function connect($uri): PromiseInterface
            {
                if ($uri === 'tcp://93.184.216.34:443') {
                    return $this->inner->connect('tcp://127.0.0.1:' . $this->localMockPort);
                }
                $this->privateDialAttempts++;

                return $this->inner->connect($uri);
            }
        };

        $dns = new StaticDnsResolver([
            'public.example' => ['93.184.216.34'],
            'metadata.internal' => ['169.254.169.254'],
        ]);

        $deadPeerId = DeviceIdentity::generate();
        $liveExitId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();

        $exitTrust = new TrustStore();
        $exitTrust->trust($clientId->publicKey, 'laptop', [CapabilityScope::NetInternetProxy]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($deadPeerId->publicKey, 'dead-exit', [CapabilityScope::NetObserve]);
        $clientTrust->trust($liveExitId->publicKey, 'live-exit', [CapabilityScope::NetObserve]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetInternetProxy],
            allowInternetProxy: true,
            allowedProxyPorts: [80, 443],
        );

        $exitServer = new NetworkServer(
            identity: $liveExitId,
            trustStore: $exitTrust,
            policy: $policy,
            loop: $loop,
            dialConnector: $mockPublicDialer,
            dnsResolver: $dns,
        );
        $exitAddr = $exitServer->listen('127.0.0.1:0');

        $client = new NetworkClient($clientId, $clientTrust, $loop);
        // Primary exit is unreachable -> client must transparently fail over to live-exit!
        $client->registerPeer($deadPeerId->peerId, [
            new PathCandidate(NetworkPathKind::DirectLanTcp, '127.0.0.1:1', priority: 100),
        ], priority: 200);
        $client->registerPeer($liveExitId->peerId, [
            new PathCandidate(NetworkPathKind::DirectLanTcp, $exitAddr, priority: 100),
        ], priority: 100);

        $socks = $client->startProxy(ProxyProtocol::Socks5);
        $http = $client->startProxy(ProxyProtocol::HttpConnect);

        // 1. SOCKS5 CONNECT to public.example:443 succeeds via failover exit.
        $socksReply = '';
        $timer = $loop->addTimer(6.0, static fn () => $loop->stop());
        $realConnector->connect('127.0.0.1:' . $socks->localPort)->then(
            static function (ConnectionInterface $conn) use (&$socksReply, $loop): void {
                $stage = 0;
                $conn->on('data', static function (string $chunk) use ($conn, &$stage, &$socksReply, $loop): void {
                    if ($stage === 0 && $chunk === "\x05\x00") {
                        $stage = 1;
                        $host = 'public.example';
                        $conn->write("\x05\x01\x00\x03" . chr(strlen($host)) . $host . pack('n', 443));

                        return;
                    }
                    if ($stage === 1 && strlen($chunk) >= 10 && ord($chunk[1]) === 0x00) {
                        $stage = 2;
                        $conn->write('hello-socks');

                        return;
                    }
                    if ($stage === 2) {
                        $socksReply .= $chunk;
                        if ($socksReply === 'EXIT-OK:hello-socks') {
                            $conn->close();
                            $loop->stop();
                        }
                    }
                });
                $conn->write("\x05\x01\x00");
            },
        );
        $loop->run();
        $loop->cancelTimer($timer);
        self::assertSame('EXIT-OK:hello-socks', $socksReply);
        self::assertSame($liveExitId->peerId, $client->exitPool->activePeerId());

        // 2. SOCKS5 CONNECT to metadata.internal:443 is blocked by SSRF guard (reply code 0x02) without dialing.
        $ssrfCode = null;
        $timer2 = $loop->addTimer(5.0, static fn () => $loop->stop());
        $realConnector->connect('127.0.0.1:' . $socks->localPort)->then(
            static function (ConnectionInterface $conn) use (&$ssrfCode, $loop): void {
                $stage = 0;
                $conn->on('data', static function (string $chunk) use ($conn, &$stage, &$ssrfCode, $loop): void {
                    if ($stage === 0 && $chunk === "\x05\x00") {
                        $stage = 1;
                        $host = 'metadata.internal';
                        $conn->write("\x05\x01\x00\x03" . chr(strlen($host)) . $host . pack('n', 443));

                        return;
                    }
                    if ($stage === 1 && strlen($chunk) >= 2) {
                        $ssrfCode = ord($chunk[1]);
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write("\x05\x01\x00");
            },
        );
        $loop->run();
        $loop->cancelTimer($timer2);
        self::assertSame(0x02, $ssrfCode);
        self::assertSame(0, $mockPublicDialer->privateDialAttempts);

        // 3. HTTP CONNECT to public.example:443 succeeds; metadata.internal returns 403 Forbidden.
        $httpReply = '';
        $timer3 = $loop->addTimer(5.0, static fn () => $loop->stop());
        $realConnector->connect('127.0.0.1:' . $http->localPort)->then(
            static function (ConnectionInterface $conn) use (&$httpReply, $loop): void {
                $established = false;
                $conn->on('data', static function (string $chunk) use ($conn, &$established, &$httpReply, $loop): void {
                    if (!$established) {
                        if (str_contains($chunk, '200 Connection Established')) {
                            $established = true;
                            $conn->write('hello-http');
                        }

                        return;
                    }
                    $httpReply .= $chunk;
                    if ($httpReply === 'EXIT-OK:hello-http') {
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write("CONNECT public.example:443 HTTP/1.1\r\nHost: public.example:443\r\n\r\n");
            },
        );
        $loop->run();
        $loop->cancelTimer($timer3);
        self::assertSame('EXIT-OK:hello-http', $httpReply);

        $forbiddenResp = '';
        $timer4 = $loop->addTimer(5.0, static fn () => $loop->stop());
        $realConnector->connect('127.0.0.1:' . $http->localPort)->then(
            static function (ConnectionInterface $conn) use (&$forbiddenResp, $loop): void {
                $conn->on('data', static function (string $chunk) use (&$forbiddenResp): void {
                    $forbiddenResp .= $chunk;
                });
                $conn->on('close', static fn () => $loop->stop());
                $conn->write("CONNECT metadata.internal:443 HTTP/1.1\r\nHost: metadata.internal:443\r\n\r\n");
            },
        );
        $loop->run();
        $loop->cancelTimer($timer4);
        self::assertStringContainsString('403 Forbidden', $forbiddenResp);
        self::assertSame(0, $mockPublicDialer->privateDialAttempts);

        // 4. Panic close tears down active peer sessions cleanly.
        $exitServer->panicCloseAllStreams();
        self::assertSame(0, $exitServer->activePeers());
        self::assertSame(0, $exitServer->activeStreams());

        $client->closeAll();
        $exitServer->close();
        $mockPublicServer->close();
    }

    public function testBandwidthPacingPreservesStrictFifoByteOrderAndDefersEof(): void
    {
        $loop = new StreamSelectLoop();
        // Server that sends a bursty 40 KB numbered payload larger than the 16 KB token-bucket burst and immediately closes.
        $expected = '';
        for ($i = 0; $i < 2_500; $i++) {
            $expected .= sprintf('%015d|', $i); // 2,500 * 16 = 40,000 bytes
        }

        $source = new SocketServer('127.0.0.1:0', [], $loop);
        $sourcePort = (int) parse_url((string) $source->getAddress(), PHP_URL_PORT);
        $source->on('connection', static function (ConnectionInterface $conn) use ($expected): void {
            // Write in varied chunk sizes (large then small) to verify delayed writes cannot reorder.
            $conn->write(substr($expected, 0, 24_000));
            $conn->write(substr($expected, 24_000, 1_000));
            $conn->write(substr($expected, 25_000, 14_000));
            $conn->end(substr($expected, 39_000));
        });

        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'laptop', [CapabilityScope::NetTunnelLoopback]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'host', [CapabilityScope::NetObserve]);

        // 800 kbps = 100 KB/s (burst ~25 KB), so 40 KB forces pacing delays while finishing in ~0.2s.
        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetTunnelLoopback],
            allowedTunnelPorts: [$sourcePort],
            maxProxyBitrateKbps: 800,
        );

        $server = new NetworkServer($serverId, $serverTrust, $policy, $loop);
        $addr = $server->listen('127.0.0.1:0');

        $client = new NetworkClient($clientId, $clientTrust, $loop);
        $client->registerPeer($serverId->peerId, [new PathCandidate(NetworkPathKind::DirectLanTcp, $addr)]);
        $fwd = $client->openPortForward($serverId->peerId, 0, NetworkRouteKind::Loopback, '127.0.0.1', $sourcePort);

        $received = '';
        $eofReached = false;
        $timer = $loop->addTimer(5.0, static fn () => $loop->stop());
        $connector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);
        $connector->connect('127.0.0.1:' . $fwd->localPort)->then(
            static function (ConnectionInterface $conn) use (&$received, &$eofReached, $loop): void {
                $conn->on('data', static function (string $c) use (&$received): void {
                    $received .= $c;
                });
                $conn->on('close', static function () use (&$eofReached, $loop): void {
                    $eofReached = true;
                    $loop->stop();
                });
            },
        );
        $loop->run();
        $loop->cancelTimer($timer);

        self::assertTrue($eofReached);
        self::assertSame(strlen($expected), strlen($received));
        self::assertSame($expected, $received, 'Paced writes must preserve strict FIFO byte order without truncation.');

        $client->closeAll();
        $server->close();
        $source->close();
    }
}
