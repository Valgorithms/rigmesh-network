<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Network\Acl\TargetAuthorizer;
use Valgorithms\Rigmesh\Network\Dns\StaticDnsResolver;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\NetworkClient;
use Valgorithms\Rigmesh\Network\NetworkServer;
use Valgorithms\Rigmesh\Network\Peripheral\PeripheralRoutePreset;
use Valgorithms\Rigmesh\Network\Tunnel\MultiplexedTunnelClient;
use Valgorithms\Rigmesh\Network\Tunnel\MultiplexedTunnelServer;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\CipherSuite;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;

final class FahTunnelTest extends TestCase
{
    public function testFahBastetPresetAndLoopbackOnlyRouteRegistration(): void
    {
        $preset = PeripheralRoutePreset::get('fah_bastet');
        self::assertNotNull($preset);
        self::assertSame(NetworkRouteKind::Loopback, $preset['kind']);
        self::assertSame(7396, $preset['default_port']);
        self::assertSame('tcp', $preset['transport']);
        self::assertSame('Folding@home Bastet Control', $preset['display_name']);

        $serverId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetTunnelLoopback],
            allowedTunnelPorts: [7396],
        );

        $server = new NetworkServer($serverId, $trust, $policy);
        $desc = $server->registerFahControlRoute();
        self::assertSame('fah-bastet', $desc->routeId);
        self::assertSame('Folding@home Bastet Control', $desc->displayName);
        self::assertSame(NetworkRouteKind::Loopback, $desc->kind);
        self::assertSame('tcp', $desc->transport);
        self::assertSame(7396, $desc->port);
        self::assertSame($serverId->peerId, $desc->peerId);

        $muxServer = new MultiplexedTunnelServer($serverId, $trust, $policy);
        $custom = $muxServer->registerFahControlRoute('fah-custom', 17396);
        self::assertSame('fah-custom', $custom->routeId);
        self::assertSame(NetworkRouteKind::Loopback, $custom->kind);
        self::assertSame(17396, $custom->port);

        $minValid = $muxServer->registerFahControlRoute('fah-min', 1024);
        self::assertSame(1024, $minValid->port);
        $maxValid = $muxServer->registerFahControlRoute('fah-max', 65535);
        self::assertSame(65535, $maxValid->port);

        foreach ([0, 80, 1023, 65536] as $invalidPort) {
            try {
                $server->registerFahControlRoute('fah-invalid', $invalidPort);
                self::fail("Expected InvalidArgumentException for port {$invalidPort}.");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        $this->expectException(InvalidArgumentException::class);
        $muxServer->registerFahControlRoute('   ', 7396);
    }

    public function testAuthorizedPeerForwardsLoopbackFahControlOverXChaCha20Poly1305Aead(): void
    {
        $loop = new StreamSelectLoop();
        $mockFah = new SocketServer('127.0.0.1:0', [], $loop);
        $fahPort = (int) parse_url((string) $mockFah->getAddress(), PHP_URL_PORT);

        $receivedCommands = [];
        $mockFah->on('connection', static function (ConnectionInterface $conn) use (&$receivedCommands): void {
            $buf = '';
            $conn->on('data', static function (string $chunk) use ($conn, &$buf, &$receivedCommands): void {
                $buf .= $chunk;
                if (str_contains($buf, "\n")) {
                    $line = trim($buf);
                    $buf = '';
                    $receivedCommands[] = $line;
                    $conn->write('{"ok":true,"state":"paused","echo":' . $line . "}\n");
                }
            });
        });

        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'operator-laptop', [
            CapabilityScope::NetObserve,
            CapabilityScope::NetTunnelLoopback,
        ]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'gpu-rig', [CapabilityScope::NetObserve]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetTunnelLoopback],
            allowedTunnelPorts: [$fahPort, 7396],
        );

        $server = new NetworkServer(
            identity: $serverId,
            trustStore: $serverTrust,
            policy: $policy,
            loop: $loop,
            defaultProfile: TrafficProfile::PublicWifi,
        );
        $addr = $server->listen('127.0.0.1:0');
        $route = $server->registerFahControlRoute('fah-bastet', $fahPort);
        self::assertSame(NetworkRouteKind::Loopback, $route->kind);
        self::assertSame($fahPort, $route->port);

        $client = new NetworkClient($clientId, $clientTrust, $loop);
        $client->registerPeer($serverId->peerId, [
            new PathCandidate(NetworkPathKind::DirectLanTcp, $addr),
        ]);

        $fwd = $client->openPortForward(
            peerId: $serverId->peerId,
            localPort: 0,
            kind: NetworkRouteKind::Loopback,
            remoteHost: '127.0.0.1',
            remotePort: $fahPort,
            routeId: 'fah-bastet',
            profile: TrafficProfile::PublicWifi,
        );

        $reply = '';
        $timer = $loop->addTimer(5.0, static fn () => $loop->stop());
        $connector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);
        $connector->connect('127.0.0.1:' . $fwd->localPort)->then(
            static function (ConnectionInterface $conn) use (&$reply, $loop): void {
                $conn->on('data', static function (string $chunk) use ($conn, &$reply, $loop): void {
                    $reply .= $chunk;
                    if (str_contains($reply, "\n")) {
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write('{"cmd":"state","state":"pause"}' . "\n");
            },
        );
        $loop->run();
        $loop->cancelTimer($timer);

        self::assertSame(['{"cmd":"state","state":"pause"}'], $receivedCommands);
        self::assertSame('{"ok":true,"state":"paused","echo":{"cmd":"state","state":"pause"}}' . "\n", $reply);

        $session = $client->sessionFor($serverId->peerId, TrafficProfile::PublicWifi);
        self::assertNotNull($session);
        self::assertSame(CipherSuite::XChaCha20Poly1305, $session->activeCipherSuite());
        // PublicWifi negotiates RIGMESH-HS-V2 with non-zero 256-byte bucketed AEAD padding.
        self::assertSame(256, $session->activePaddingBucketBytes());
        self::assertGreaterThan(0, $session->bytesTx());
        self::assertGreaterThan(0, $session->bytesRx());

        $client->closeAll();
        $server->close();
        $mockFah->close();
    }

    public function testTargetAuthorizerEnforcesPort7396LoopbackPolicyAndRejections(): void
    {
        $dns = new StaticDnsResolver([]);
        $peerId = DeviceIdentity::generate();

        $allowedTrust = new TrustStore();
        $allowedPeer = $allowedTrust->trust($peerId->publicKey, 'operator', [CapabilityScope::NetTunnelLoopback]);

        $missingScopeTrust = new TrustStore();
        $missingScopePeer = $missingScopeTrust->trust($peerId->publicKey, 'observer', [CapabilityScope::NetObserve]);

        $revokedTrust = new TrustStore();
        $revokedTrust->trust($peerId->publicKey, 'revoked', [CapabilityScope::NetTunnelLoopback]);
        $revokedTrust->revoke($peerId->peerId);
        $revokedPeer = $revokedTrust->get($peerId->peerId);
        self::assertNotNull($revokedPeer);

        $basePolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetTunnelLoopback],
            allowedTunnelPorts: [7396],
        );
        $auth = new TargetAuthorizer($basePolicy, $dns);

        // Authorized peer on LAN targeting 7396 succeeds and pins dial_ip strictly to 127.0.0.1 even if non-loopback host is passed.
        $res = $this->resolveSync($auth->authorize($allowedPeer, NetworkRouteKind::Loopback, '192.168.1.50', 7396, [
            'network_scope' => NetworkScope::Lan,
        ]));
        self::assertTrue($res['allowed']);
        self::assertSame('ok', $res['code']);
        self::assertSame('127.0.0.1', $res['dial_ip']);
        self::assertSame(7396, $res['dial_port']);

        // Revoked peer rejected with policy_denied.
        $res = $this->resolveSync($auth->authorize($revokedPeer, NetworkRouteKind::Loopback, '127.0.0.1', 7396, [
            'network_scope' => NetworkScope::Lan,
        ]));
        self::assertFalse($res['allowed']);
        self::assertSame('policy_denied', $res['code']);

        // Peer missing NetTunnelLoopback rejected with policy_denied.
        $res = $this->resolveSync($auth->authorize($missingScopePeer, NetworkRouteKind::Loopback, '127.0.0.1', 7396, [
            'network_scope' => NetworkScope::Lan,
        ]));
        self::assertFalse($res['allowed']);
        self::assertSame('policy_denied', $res['code']);

        // Unauthorized WAN request rejected with policy_denied when wanEnabled = false.
        $res = $this->resolveSync($auth->authorize($allowedPeer, NetworkRouteKind::Loopback, '127.0.0.1', 7396, [
            'network_scope' => NetworkScope::WanDirect,
        ]));
        self::assertFalse($res['allowed']);
        self::assertSame('policy_denied', $res['code']);

        // Host with networkEnabled = false rejected with policy_denied.
        $disabledAuth = new TargetAuthorizer(SharePolicy::localOnly(), $dns);
        $res = $this->resolveSync($disabledAuth->authorize($allowedPeer, NetworkRouteKind::Loopback, '127.0.0.1', 7396, [
            'network_scope' => NetworkScope::Lan,
        ]));
        self::assertFalse($res['allowed']);
        self::assertSame('policy_denied', $res['code']);

        // Disallowed port rejected with policy_denied.
        $disallowedPortPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetTunnelLoopback],
            allowedTunnelPorts: [8080],
        );
        $disallowedPortAuth = new TargetAuthorizer($disallowedPortPolicy, $dns);
        $res = $this->resolveSync($disallowedPortAuth->authorize($allowedPeer, NetworkRouteKind::Loopback, '127.0.0.1', 7396, [
            'network_scope' => NetworkScope::Lan,
        ]));
        self::assertFalse($res['allowed']);
        self::assertSame('policy_denied', $res['code']);
    }

    public function testLiveTunnelRejectsUnauthorizedPeersMissingScopeDisabledNetworkDisallowedPortAndWan(): void
    {
        $loop = new StreamSelectLoop();
        $mockFah = new SocketServer('127.0.0.1:0', [], $loop);
        $fahPort = (int) parse_url((string) $mockFah->getAddress(), PHP_URL_PORT);
        $mockConnections = 0;
        $mockFah->on('connection', static function (ConnectionInterface $conn) use (&$mockConnections): void {
            $mockConnections++;
            $conn->close();
        });

        $serverId = DeviceIdentity::generate();
        $trustedClientId = DeviceIdentity::generate();
        $missingScopeClientId = DeviceIdentity::generate();
        $revokedClientId = DeviceIdentity::generate();
        $untrustedClientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($trustedClientId->publicKey, 'trusted-op', [CapabilityScope::NetTunnelLoopback]);
        $serverTrust->trust($missingScopeClientId->publicKey, 'observer-only', [CapabilityScope::NetObserve]);
        $serverTrust->trust($revokedClientId->publicKey, 'revoked-op', [CapabilityScope::NetTunnelLoopback]);
        $serverTrust->revoke($revokedClientId->peerId);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'gpu-rig', [CapabilityScope::NetObserve]);

        $lanPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetTunnelLoopback],
            allowedTunnelPorts: [$fahPort],
            wanEnabled: false,
        );

        // 1. Untrusted peer rejected at handshake; 0 connections reach mock FAH listener.
        $server = new NetworkServer($serverId, $serverTrust, $lanPolicy, $loop, defaultProfile: TrafficProfile::PublicWifi);
        $addr = $server->listen('127.0.0.1:0');
        $server->registerFahControlRoute('fah-bastet', $fahPort);

        $untrustedErr = $this->attemptOpenStream($loop, $untrustedClientId, $clientTrust, $addr, NetworkRouteKind::Loopback, '127.0.0.1', $fahPort, 'fah-bastet');
        self::assertNotNull($untrustedErr);

        // 2. Revoked peer rejected at handshake; 0 connections reach mock FAH listener.
        $revokedErr = $this->attemptOpenStream($loop, $revokedClientId, $clientTrust, $addr, NetworkRouteKind::Loopback, '127.0.0.1', $fahPort, 'fah-bastet');
        self::assertNotNull($revokedErr);

        // 3. Peer missing NetTunnelLoopback rejected with policy_denied.
        $missingScopeErr = $this->attemptOpenStream($loop, $missingScopeClientId, $clientTrust, $addr, NetworkRouteKind::Loopback, '127.0.0.1', $fahPort, 'fah-bastet');
        self::assertNotNull($missingScopeErr);
        self::assertStringContainsString('policy_denied', $missingScopeErr);

        // 4. Disallowed port (7396 not in allowedTunnelPorts) rejected with policy_denied.
        $server->registerFahControlRoute('fah-7396', 7396);
        $disallowedPortErr = $this->attemptOpenStream($loop, $trustedClientId, $clientTrust, $addr, NetworkRouteKind::Loopback, '127.0.0.1', 7396, 'fah-7396');
        self::assertNotNull($disallowedPortErr);
        self::assertStringContainsString('policy_denied', $disallowedPortErr);
        $server->close();

        // 5. Host with networkEnabled = false closes incoming peer connections before handshake/relay.
        $disabledServer = new NetworkServer($serverId, $serverTrust, SharePolicy::localOnly(), $loop, defaultProfile: TrafficProfile::PublicWifi);
        $disabledAddr = $disabledServer->listen('127.0.0.1:0');
        $disabledServer->registerFahControlRoute('fah-bastet', $fahPort);
        $disabledErr = $this->attemptOpenStream($loop, $trustedClientId, $clientTrust, $disabledAddr, NetworkRouteKind::Loopback, '127.0.0.1', $fahPort, 'fah-bastet');
        self::assertNotNull($disabledErr);
        self::assertSame(0, $disabledServer->activePeers());
        $disabledServer->close();

        // 6. Unauthorized WAN request rejected with policy_denied when incomingScope is WanDirect and wanEnabled = false.
        $wanServer = new NetworkServer(
            identity: $serverId,
            trustStore: $serverTrust,
            policy: $lanPolicy,
            loop: $loop,
            defaultProfile: TrafficProfile::PublicWifi,
            incomingScope: NetworkScope::WanDirect,
        );
        $wanAddr = $wanServer->listen('127.0.0.1:0');
        $wanServer->registerFahControlRoute('fah-bastet', $fahPort);
        $wanErr = $this->attemptOpenStream($loop, $trustedClientId, $clientTrust, $wanAddr, NetworkRouteKind::Loopback, '127.0.0.1', $fahPort, 'fah-bastet');
        self::assertNotNull($wanErr);
        self::assertStringContainsString('policy_denied', $wanErr);
        $wanServer->close();

        self::assertSame(0, $mockConnections, 'Rejected tunnel attempts must never connect to local FAH listener.');
        $mockFah->close();
    }

    private function attemptOpenStream(
        StreamSelectLoop $loop,
        DeviceIdentity $clientId,
        TrustStore $clientTrust,
        string $serverAddr,
        NetworkRouteKind $kind,
        string $host,
        int $port,
        ?string $routeId,
    ): ?string {
        $client = new MultiplexedTunnelClient(
            identity: $clientId,
            trustStore: $clientTrust,
            candidates: [new PathCandidate(NetworkPathKind::DirectLanTcp, $serverAddr)],
            profile: TrafficProfile::PublicWifi,
            loop: $loop,
            handshakeTimeoutSeconds: 2.0,
            openStreamTimeoutSeconds: 2.0,
        );

        $err = null;
        $timer = $loop->addTimer(3.0, static fn () => $loop->stop());
        $client->openRouteStream($kind, $host, $port, $routeId)->then(
            static function () use ($loop): void {
                $loop->stop();
            },
            static function (Throwable $e) use (&$err, $loop): void {
                $err = $e->getMessage();
                $loop->stop();
            },
        );
        $loop->run();
        $loop->cancelTimer($timer);
        $client->close();

        return $err;
    }

    /**
     * @param \React\Promise\PromiseInterface<array{allowed: bool, code: string, reason: string, dial_ip: ?string, dial_port: int}> $promise
     * @return array{allowed: bool, code: string, reason: string, dial_ip: ?string, dial_port: int}
     */
    private function resolveSync(\React\Promise\PromiseInterface $promise): array
    {
        $resolved = null;
        $promise->then(static function (array $value) use (&$resolved): void {
            $resolved = $value;
        });
        self::assertIsArray($resolved);

        return $resolved;
    }
}
