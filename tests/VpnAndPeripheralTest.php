<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use RuntimeException;
use Valgorithms\Rigmesh\Network\Acl\IpRangeMatcher;
use Valgorithms\Rigmesh\Network\Acl\LanTargetRule;
use Valgorithms\Rigmesh\Network\Dns\SystemNameserverDiscovery;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\NetworkClient;
use Valgorithms\Rigmesh\Network\NetworkServer;
use Valgorithms\Rigmesh\Network\Peripheral\PeripheralRoutePreset;
use Valgorithms\Rigmesh\Network\Vpn\InMemoryTunAdapter;
use Valgorithms\Rigmesh\Network\Vpn\IpPacketInspector;
use Valgorithms\Rigmesh\Network\Vpn\NativeTunBridgeAdapter;
use Valgorithms\Rigmesh\Network\Vpn\RouteGuard;
use Valgorithms\Rigmesh\Network\Vpn\VpnPacketCodec;
use Valgorithms\Rigmesh\Network\Vpn\WireGuardConfigGenerator;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;

final class VpnAndPeripheralTest extends TestCase
{
    private static function buildIpv4TcpPacket(string $srcIp, string $dstIp, int $srcPort, int $dstPort, string $payload = ''): string
    {
        $totalLen = 20 + 20 + strlen($payload);
        $ipHdr = pack('CCnnnCCn', 0x45, 0, $totalLen, 1, 0, 64, IpPacketInspector::PROTO_TCP, 0)
            . inet_pton($srcIp)
            . inet_pton($dstIp);
        $tcpHdr = pack('nnNNCCnnn', $srcPort, $dstPort, 1, 0, 0x50, 0x02, 65535, 0, 0);

        return $ipHdr . $tcpHdr . $payload;
    }

    private static function buildIpv6UdpPacket(string $srcIp, string $dstIp, int $srcPort, int $dstPort, string $payload = ''): string
    {
        $udpLen = 8 + strlen($payload);
        $ipHdr = pack('NnCC', 0x60000000, $udpLen, IpPacketInspector::PROTO_UDP, 64)
            . inet_pton($srcIp)
            . inet_pton($dstIp);
        $udpHdr = pack('nnnn', $srcPort, $dstPort, $udpLen, 0);

        return $ipHdr . $udpHdr . $payload;
    }

    public function testVpnPacketCodecRoundTripPartialAndMtuEnforcement(): void
    {
        $pkt1 = self::buildIpv4TcpPacket('10.8.0.2', '93.184.216.34', 50000, 443, 'hello');
        $pkt2 = self::buildIpv6UdpPacket('fd00::2', '2606:4700:4700::1111', 51000, 443, 'world');

        $stream = VpnPacketCodec::encode($pkt1) . VpnPacketCodec::encode($pkt2);
        $buf = substr($stream, 0, 15);
        self::assertSame([], VpnPacketCodec::drain($buf));

        $buf .= substr($stream, 15);
        $packets = VpnPacketCodec::drain($buf);
        self::assertSame([$pkt1, $pkt2], $packets);
        self::assertSame('', $buf);

        // Oversized packet rejected.
        $badBuf = pack('n', 1500) . str_repeat('X', 1500);
        try {
            VpnPacketCodec::drain($badBuf, 1420);
            self::fail('Expected RuntimeException for packet exceeding MTU.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('max MTU', $e->getMessage());
        }

        $this->expectException(InvalidArgumentException::class);
        VpnPacketCodec::encode($pkt1, 500);
    }

    public function testIpPacketInspectorEnforcesSsrfLanAllowlistAndPorts(): void
    {
        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetVpnExit],
            allowedLanTargets: ['192.168.1.50:631'],
            allowedProxyPorts: [80, 443],
            allowVpnExit: true,
        );
        $lanRules = [LanTargetRule::parse('192.168.1.50:631')];

        // Allowed public IPv4 & IPv6 on port 443.
        $pubV4 = self::buildIpv4TcpPacket('10.8.0.2', '93.184.216.34', 50001, 443);
        $r1 = IpPacketInspector::isDestinationAllowed($pubV4, $policy, $lanRules);
        self::assertTrue($r1['allowed']);
        self::assertSame('93.184.216.34', $r1['info']['dst_ip']);

        $pubV6 = self::buildIpv6UdpPacket('fd00::2', '2606:4700:4700::1111', 50002, 443);
        self::assertTrue(IpPacketInspector::isDestinationAllowed($pubV6, $policy, $lanRules)['allowed']);

        // SSRF blocked: cloud metadata, loopback, ULA, 6to4.
        foreach (['169.254.169.254', '127.0.0.1', '10.0.0.5'] as $blockedV4) {
            $pkt = self::buildIpv4TcpPacket('10.8.0.2', $blockedV4, 50003, 443);
            $res = IpPacketInspector::isDestinationAllowed($pkt, $policy, $lanRules);
            self::assertFalse($res['allowed'], "Expected SSRF block for {$blockedV4}");
            self::assertSame('ssrf_blocked', $res['code']);
        }
        foreach (['fc00::1', '2002:7f00:0001::1'] as $blockedV6) {
            $pkt = self::buildIpv6UdpPacket('fd00::2', $blockedV6, 50004, 443);
            $res = IpPacketInspector::isDestinationAllowed($pkt, $policy, $lanRules);
            self::assertFalse($res['allowed'], "Expected SSRF block for {$blockedV6}");
            self::assertSame('ssrf_blocked', $res['code']);
        }

        // Explicit LAN allowlist allows IPP printer packet on port 631, rejects port 22.
        $printerPkt = self::buildIpv4TcpPacket('10.8.0.2', '192.168.1.50', 50005, 631);
        self::assertTrue(IpPacketInspector::isDestinationAllowed($printerPkt, $policy, $lanRules)['allowed']);
        $sshPkt = self::buildIpv4TcpPacket('10.8.0.2', '93.184.216.34', 50006, 22);
        self::assertFalse(IpPacketInspector::isDestinationAllowed($sshPkt, $policy, $lanRules)['allowed']);

        // Malformed truncated packet rejected.
        self::assertSame('malformed_packet', IpPacketInspector::isDestinationAllowed("\x45\x00\x00", $policy, $lanRules)['code']);
    }

    public function testRouteGuardWireGuardConfigPresetsAndDnsDiscovery(): void
    {
        $plan = RouteGuard::buildPlan(
            interfaceCidr: '10.8.0.2/24',
            peerEndpointIps: ['203.0.113.10', '2001:db8::10'],
            dnsServers: ['1.1.1.1', '2606:4700:4700::1111'],
            mtu: 1420,
            fullTunnel: true,
        );
        self::assertSame(['203.0.113.10/32', '2001:db8::10/128'], $plan['excluded_host_routes']);
        self::assertTrue($plan['dns_leak_protection']);

        $ini = WireGuardConfigGenerator::generate(
            clientPrivateKeyB64: 'cHJpdmF0ZS1rZXktc2VjcmV0',
            interfaceAddressCidr: '10.8.0.2/24',
            peerPublicKeyB64: 'cHVibGljLWtleS1wZWVy',
            peerEndpoint: '203.0.113.10:51820',
            dnsServers: ['1.1.1.1'],
            presharedKeyB64: 'cHNrLXNlY3JldA==',
        );
        $redacted = WireGuardConfigGenerator::sanitizeForDisplay($ini);
        self::assertStringNotContainsString('cHJpdmF0ZS1rZXktc2VjcmV0', $redacted);
        self::assertStringNotContainsString('cHNrLXNlY3JldA==', $redacted);
        self::assertStringContainsString('PrivateKey = [REDACTED]', $redacted);
        self::assertStringContainsString('PresharedKey = [REDACTED]', $redacted);

        $printer = PeripheralRoutePreset::get('ipp_printer');
        self::assertNotNull($printer);
        self::assertSame(NetworkRouteKind::LanForward, $printer['kind']);
        self::assertSame(631, $printer['default_port']);
        self::assertNotNull(PeripheralRoutePreset::get('usbip_bus'));
        self::assertNotNull(PeripheralRoutePreset::get('adb_device'));

        $servers = SystemNameserverDiscovery::discover();
        self::assertNotEmpty($servers);
        foreach ($servers as $ip) {
            self::assertNotNull(IpRangeMatcher::normalizeIp($ip));
        }
    }

    public function testEndToEndVpnTunnelOverTlsWithSsrfDropAndPanicTeardown(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'laptop', [CapabilityScope::NetVpnExit]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'exit-pc', [CapabilityScope::NetObserve]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetVpnExit],
            allowInternetProxy: true,
            allowVpnExit: true,
            allowedProxyPorts: [80, 443],
        );

        $serverTun = new InMemoryTunAdapter();
        $serverTun->open('rigmesh-srv0', 1420);

        $server = new NetworkServer(
            identity: $serverId,
            trustStore: $serverTrust,
            policy: $policy,
            loop: $loop,
            defaultProfile: TrafficProfile::PublicWifi,
        );
        $server->attachTunAdapter($serverTun);
        $tlsAddr = $server->listenTls('127.0.0.1:0');
        $server->registerPeripheralRoute('office-ipp', 'ipp_printer', '192.168.1.50');

        $clientTun = new InMemoryTunAdapter();
        $clientTun->open('rigmesh-cli0', 1420);

        $client = new NetworkClient($clientId, $clientTrust, $loop);
        $client->registerPeer($serverId->peerId, [
            new PathCandidate(NetworkPathKind::TlsTcp, $tlsAddr, priority: 100, tlsServerName: 'rigmesh.local'),
        ]);

        $pubV4 = self::buildIpv4TcpPacket('10.8.0.2', '93.184.216.34', 52000, 443, 'vpn-v4-ok');
        $pubV6 = self::buildIpv6UdpPacket('fd00::2', '2606:4700:4700::1111', 52001, 443, 'vpn-v6-ok');
        $ssrfPkt = self::buildIpv4TcpPacket('10.8.0.2', '169.254.169.254', 52002, 80, 'blocked');

        $vpnDesc = null;
        $err = null;
        $timer = $loop->addTimer(6.0, static fn () => $loop->stop());

        $client->startVpnTunnel($clientTun, $serverId->peerId, TrafficProfile::PublicWifi)->then(
            static function ($desc) use (&$vpnDesc, $clientTun, $serverTun, $pubV4, $pubV6, $ssrfPkt, $loop): void {
                $vpnDesc = $desc;
                $clientTun->injectOutboundPacket($ssrfPkt);
                $clientTun->injectOutboundPacket($pubV4);
                $clientTun->injectOutboundPacket($pubV6);
                // After uplink packets arrive at server TUN, inject them as downlink replies.
                $loop->addTimer(0.15, static function () use ($serverTun, $loop): void {
                    foreach ($serverTun->drainWrittenPackets() as $p) {
                        $serverTun->injectOutboundPacket($p);
                    }
                    $loop->addTimer(0.15, static fn () => $loop->stop());
                });
            },
            static function (\Throwable $e) use (&$err, $loop): void {
                $err = $e;
                $loop->stop();
            },
        );

        $loop->run();
        $loop->cancelTimer($timer);

        self::assertNull($err, $err?->getMessage() ?? '');
        self::assertNotNull($vpnDesc);
        self::assertSame(NetworkRouteKind::VpnExit, $vpnDesc->kind);

        // Client received ONLY the two public packets echoed back; SSRF metadata packet was dropped on server.
        self::assertSame([$pubV4, $pubV6], $clientTun->drainWrittenPackets());

        $status = $server->status();
        self::assertTrue($status['vpn_attached']);
        self::assertSame(1, $status['vpn_dropped_packets']);
        self::assertSame(['ssrf_blocked:tcp:80' => 1], $status['vpn_drop_breakdown']);
        self::assertStringNotContainsString('169.254.169.254', (string) json_encode($status['vpn_drop_breakdown']));

        // Panic close tears down VPN stream immediately.
        $server->panicCloseAllStreams();
        self::assertSame(0, $server->activePeers());
        self::assertSame(0, $server->activeStreams());

        $client->closeAll();
        $server->close();
        $clientTun->close();
        $serverTun->close();
    }

    public function testNativeTunBridgeAdapterRejectsMissingBinaryAndReportsConnectionState(): void
    {
        $loop = new StreamSelectLoop();
        $missingPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-nonexistent-tun-bridge-' . bin2hex(random_bytes(8));
        $adapter = new NativeTunBridgeAdapter($missingPath, $loop);

        self::assertFalse($adapter->isConnected());

        try {
            $adapter->open('rigmesh-test0', 1420);
            self::fail('Expected RuntimeException when native TUN bridge binary does not exist.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('not found', $e->getMessage());
        }
        self::assertFalse($adapter->isConnected());

        $pkt = self::buildIpv4TcpPacket('10.8.0.2', '93.184.216.34', 53000, 443, 'offline');
        try {
            $adapter->writePacket($pkt);
            self::fail('Expected RuntimeException when writing to a disconnected native TUN bridge.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('not connected', $e->getMessage());
        }

        $adapter->close();
        $adapter->close();
        self::assertFalse($adapter->isConnected());
    }
}
