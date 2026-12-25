<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Tests;

use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Network\Failover\ExitNodePool;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\Limiter\TokenBucketLimiter;
use Valgorithms\Rigmesh\Network\Profile\NetworkConditionDetector;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;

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
}
