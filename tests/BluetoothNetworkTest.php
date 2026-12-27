<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\SocketServer;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Network\Bluetooth\BluetoothEndpoint;
use Valgorithms\Rigmesh\Network\Bluetooth\NativeBluetoothBridge;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\Failover\PathConnector;
use Valgorithms\Rigmesh\Network\NetworkClient;
use Valgorithms\Rigmesh\Network\NetworkServer;
use Valgorithms\Rigmesh\Network\Profile\NetworkConditionDetector;
use Valgorithms\Rigmesh\Network\Profile\TrafficProfileConfig;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\BluetoothTransport;

final class BluetoothNetworkTest extends TestCase
{
    public function testBluetoothTrafficProfileAndConditionDetector(): void
    {
        $btCfg = TrafficProfileConfig::forProfile(TrafficProfile::Bluetooth);
        self::assertSame(TrafficProfile::Bluetooth, $btCfg->profile);
        self::assertSame(0, $btCfg->paddingBucketBytes);
        self::assertSame(1_024, $btCfg->maxChunkBytes);
        self::assertSame(45, $btCfg->keepaliveSeconds);
        self::assertFalse($btCfg->requireOuterTls);
        self::assertSame(NetworkPathKind::BluetoothPan, $btCfg->pathLadder[0]);
        self::assertSame(NetworkPathKind::BluetoothRfcomm, $btCfg->pathLadder[1]);

        $autoCfg = TrafficProfileConfig::forProfile(TrafficProfile::Auto);
        $btPanIdx = array_search(NetworkPathKind::BluetoothPan, $autoCfg->pathLadder, true);
        $btRfcommIdx = array_search(NetworkPathKind::BluetoothRfcomm, $autoCfg->pathLadder, true);
        $relayIdx = array_search(NetworkPathKind::BlindRelayTcp, $autoCfg->pathLadder, true);
        self::assertIsInt($btPanIdx);
        self::assertIsInt($btRfcommIdx);
        self::assertIsInt($relayIdx);
        self::assertLessThan($relayIdx, $btPanIdx);
        self::assertLessThan($relayIdx, $btRfcommIdx);

        $detected = NetworkConditionDetector::recommend(['network_scope' => NetworkScope::Bluetooth]);
        self::assertSame(TrafficProfile::Bluetooth, $detected->profile);
    }

    public function testBluetoothEndpointParsingValidationAndPrivacyRedaction(): void
    {
        $rfcomm = BluetoothEndpoint::parse('bt+rfcomm://aa-bb-cc-dd-ee-ff/7');
        self::assertSame(NetworkPathKind::BluetoothRfcomm, $rfcomm->kind);
        self::assertSame('AA:BB:CC:DD:EE:FF', $rfcomm->mac);
        self::assertSame(7, $rfcomm->channel);
        self::assertSame(BluetoothTransport::RIGMESH_SPP_UUID, $rfcomm->uuid);
        $safeRfcomm = $rfcomm->toSafeString();
        self::assertStringNotContainsString('AA:BB:CC:DD:EE:FF', $safeRfcomm);
        self::assertStringContainsString('[REDACTED_MAC]', $safeRfcomm);

        $customUuid = '12345678-1234-1234-1234-123456789abc';
        $withUuid = BluetoothEndpoint::parse("bt+rfcomm://11:22:33:44:55:66/{$customUuid}");
        self::assertNull($withUuid->channel);
        self::assertSame($customUuid, $withUuid->uuid);

        $pan = BluetoothEndpoint::parse('bt+pan://192.168.44.1:45130');
        self::assertSame(NetworkPathKind::BluetoothPan, $pan->kind);
        self::assertSame('tcp://192.168.44.1:45130', $pan->toDialTcpUri());
        self::assertStringNotContainsString('192.168.44.1', $pan->toSafeString());
        self::assertStringContainsString('[REDACTED_IP]', $pan->toSafeString());

        $panCand = new PathCandidate(NetworkPathKind::BluetoothPan, 'bt+pan://192.168.44.1:45130');
        self::assertTrue($panCand->usesBluetooth());
        self::assertTrue($panCand->isBluetoothPan());
        self::assertFalse($panCand->isBluetoothRfcomm());

        $rfCand = new PathCandidate(NetworkPathKind::BluetoothRfcomm, 'bt+rfcomm://AA:BB:CC:DD:EE:FF');
        self::assertTrue($rfCand->usesBluetooth());
        self::assertTrue($rfCand->isBluetoothRfcomm());
        self::assertFalse($rfCand->isBluetoothPan());

        try {
            BluetoothEndpoint::parse('bt+rfcomm://AA:BB:CC:DD:EE:FF/31');
            self::fail('Expected invalid RFCOMM channel > 30 to throw.');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        try {
            BluetoothEndpoint::parse('bt+rfcomm://not-a-mac');
            self::fail('Expected invalid Bluetooth MAC to throw.');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }
    }

    public function testNativeBluetoothBridgeGuardsAgainstInvalidBinaryAndNonLoopbackTargets(): void
    {
        self::assertSame('127.0.0.1:45130', NativeBluetoothBridge::parseLoopbackHostPort('tcp://127.0.0.1:45130'));
        self::assertSame('127.0.0.1:45130', NativeBluetoothBridge::parseLoopbackHostPort('127.0.0.1:45130'));

        foreach (['0.0.0.0:45130', '192.168.1.10:45130', '127.0.0.1:0', 'not-valid'] as $bad) {
            try {
                NativeBluetoothBridge::parseLoopbackHostPort($bad);
                self::fail("Expected non-loopback/invalid forward target '{$bad}' to be rejected.");
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        $bridge = new NativeBluetoothBridge('/nonexistent/rigmesh_bt_bridge');
        try {
            $bridge->startServerBridge('127.0.0.1:45130');
            self::fail('Expected missing binary exception.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('not found', $e->getMessage());
        }

        $dialErr = null;
        $bridge->dialRfcomm(BluetoothEndpoint::rfcomm('AA:BB:CC:DD:EE:FF'))->then(
            null,
            static function (Throwable $e) use (&$dialErr): void {
                $dialErr = $e->getMessage();
            },
        );
        self::assertNotNull($dialErr);
        self::assertStringContainsString('not found', $dialErr);
        $bridge->close();
    }

    public function testPathConnectorAndNetworkClientWorkOverBluetoothPanAndRfcommDialer(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'bt-client', [
            CapabilityScope::NetObserve,
            CapabilityScope::NetTunnelLoopback,
        ]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'bt-server', [
            CapabilityScope::NetObserve,
            CapabilityScope::NetTunnelLoopback,
        ]);

        // Echo backend behind the Bluetooth exit server.
        $echoServer = new SocketServer('127.0.0.1:0', [], $loop);
        $echoPort = (int) parse_url((string) $echoServer->getAddress(), PHP_URL_PORT);
        $echoServer->on('connection', static function (ConnectionInterface $conn): void {
            $conn->on('data', static function (string $chunk) use ($conn): void {
                $conn->write('BT-ECHO:' . $chunk);
            });
        });

        // Host policy keeps WAN disabled, proving NetworkScope::Bluetooth works locally without WAN.
        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetObserve, CapabilityScope::NetTunnelLoopback],
            wanEnabled: false,
            allowedTunnelPorts: [$echoPort],
        );

        $server = new NetworkServer(
            identity: $serverId,
            trustStore: $serverTrust,
            policy: $policy,
            loop: $loop,
            defaultProfile: TrafficProfile::Bluetooth,
            incomingScope: NetworkScope::Bluetooth,
            osEnv: OsEnvironment::Windows,
        );
        $server->enableBluetoothPan(true);
        $serverAddr = $server->listen('127.0.0.1:0');
        $serverPort = (int) parse_url($serverAddr, PHP_URL_PORT);

        $exitDesc = $server->exitDescriptor();
        self::assertContains(NetworkPathKind::BluetoothPan, $exitDesc->supportedPaths);
        self::assertSame(TrafficProfile::Bluetooth, $exitDesc->defaultProfile);
        self::assertFalse($server->status()['listening_bluetooth']);

        // Injected RFCOMM dialer simulating NativeBluetoothBridge connecting to the server's loopback socket.
        $realConnector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);
        $dialedEndpoint = null;
        $rfcommDialer = static function (BluetoothEndpoint $ep) use ($realConnector, $serverAddr, &$dialedEndpoint): PromiseInterface {
            $dialedEndpoint = $ep;

            return $realConnector->connect($serverAddr);
        };

        $pathConnector = new PathConnector($loop, null, null, $rfcommDialer);
        $client = new NetworkClient($clientId, $clientTrust, $loop, $pathConnector);

        // Register a Bluetooth RFCOMM candidate; client opens a loopback port forward using TrafficProfile::Bluetooth.
        $client->registerPeer($serverId->peerId, [
            new PathCandidate(NetworkPathKind::BluetoothRfcomm, 'bt+rfcomm://AA:BB:CC:DD:EE:FF/5', priority: 100, timeoutSeconds: 2.0),
        ]);
        $fwd = $client->openPortForward(
            peerId: $serverId->peerId,
            localPort: 0,
            kind: NetworkRouteKind::Loopback,
            remoteHost: '127.0.0.1',
            remotePort: $echoPort,
            profile: TrafficProfile::Bluetooth,
        );

        $received = '';
        $guard = $loop->addTimer(4.0, static fn () => $loop->stop());

        $realConnector->connect('tcp://127.0.0.1:' . $fwd->localPort)->then(
            static function (ConnectionInterface $conn) use (&$received, $loop): void {
                $conn->on('data', static function (string $data) use (&$received, $conn, $loop): void {
                    $received .= $data;
                    if ($received === 'BT-ECHO:ping-rfcomm') {
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write('ping-rfcomm');
            },
        );

        $loop->run();
        $loop->cancelTimer($guard);

        self::assertSame('BT-ECHO:ping-rfcomm', $received);
        self::assertInstanceOf(BluetoothEndpoint::class, $dialedEndpoint);
        self::assertSame('AA:BB:CC:DD:EE:FF', $dialedEndpoint->mac);
        self::assertSame(5, $dialedEndpoint->channel);
        self::assertSame(
            NetworkPathKind::BluetoothRfcomm,
            $client->sessionFor($serverId->peerId, TrafficProfile::Bluetooth)?->activePathKind(),
        );

        // Verify BT-PAN candidate URI normalization (`bt+pan://127.0.0.1:<port>`) dials directly via PathConnector.
        $panRes = null;
        $guard2 = $loop->addTimer(3.0, static fn () => $loop->stop());
        $pathConnector->connectWithFallback([
            new PathCandidate(NetworkPathKind::BluetoothPan, "bt+pan://127.0.0.1:{$serverPort}", timeoutSeconds: 2.0),
        ])->then(static function (array $res) use (&$panRes, $loop): void {
            $panRes = $res;
            $res['connection']->close();
            $loop->stop();
        });
        $loop->run();
        $loop->cancelTimer($guard2);

        self::assertNotNull($panRes);
        self::assertSame(NetworkPathKind::BluetoothPan, $panRes['candidate']->kind);

        // Verify unconfigured RFCOMM dialer fails cleanly without leaking MAC addresses.
        $noBtConnector = new PathConnector($loop);
        $errMsg = null;
        $noBtConnector->connectWithFallback([
            new PathCandidate(NetworkPathKind::BluetoothRfcomm, 'bt+rfcomm://11:22:33:44:55:66', timeoutSeconds: 1.0),
        ])->then(
            null,
            static function (Throwable $e) use (&$errMsg): void {
                $errMsg = $e->getMessage();
            },
        );
        self::assertNotNull($errMsg);
        self::assertStringContainsString('not configured', $errMsg);
        self::assertStringNotContainsString('11:22:33:44:55:66', $errMsg);

        $client->closeAll();
        $server->close();
        $echoServer->close();
    }
}
