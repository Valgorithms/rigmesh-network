<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network;

use React\EventLoop\LoopInterface;
use React\Socket\ConnectorInterface;
use Valgorithms\Rigmesh\Network\Dns\DnsResolverInterface;
use Valgorithms\Rigmesh\Network\Tunnel\MultiplexedTunnelServer;
use Valgorithms\Rigmesh\Network\Vpn\TunAdapterInterface;
use Valgorithms\Rigmesh\Protocol\Dto\NetworkExitDescriptor;
use Valgorithms\Rigmesh\Protocol\Dto\NetworkRouteDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\BluetoothTransport;

/**
 * Top-level host façade for rigmesh-network, wired into Valgorithms\Rigmesh\Node.
 */
final class NetworkServer
{
    private readonly MultiplexedTunnelServer $server;

    public function __construct(
        DeviceIdentity $identity,
        TrustStore $trustStore,
        SharePolicy $policy,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $dialConnector = null,
        ?DnsResolverInterface $dnsResolver = null,
        TrafficProfile $defaultProfile = TrafficProfile::Auto,
        NetworkScope $incomingScope = NetworkScope::Lan,
        OsEnvironment $osEnv = OsEnvironment::Unknown,
        bool $allowTestNonPublicOverride = false,
    ) {
        $this->server = new MultiplexedTunnelServer(
            identity: $identity,
            trustStore: $trustStore,
            policy: $policy,
            loop: $loop,
            dialConnector: $dialConnector,
            dnsResolver: $dnsResolver,
            defaultProfile: $defaultProfile,
            incomingScope: $incomingScope,
            osEnv: $osEnv,
            allowTestNonPublicOverride: $allowTestNonPublicOverride,
        );
    }

    public function listen(string $uri = '127.0.0.1:0'): string
    {
        return $this->server->listen($uri);
    }

    public function listenTls(string $uri = '127.0.0.1:0', ?string $pemPath = null): string
    {
        return $this->server->listenTls($uri, $pemPath);
    }

    public function address(): ?string
    {
        return $this->server->address();
    }

    public function tlsAddress(): ?string
    {
        return $this->server->tlsAddress();
    }

    public function listenBluetooth(
        string $btBridgeBinaryPath,
        string $uuid = BluetoothTransport::RIGMESH_SPP_UUID,
        ?int $channel = null,
        string $serviceName = 'Rigmesh Network RFCOMM',
    ): string {
        return $this->server->listenBluetooth($btBridgeBinaryPath, $uuid, $channel, $serviceName);
    }

    public function enableBluetoothPan(bool $enabled = true): void
    {
        $this->server->enableBluetoothPan($enabled);
    }

    public function bluetoothBridgeRunning(): bool
    {
        return $this->server->bluetoothBridgeRunning();
    }

    public function bluetoothUuid(): ?string
    {
        return $this->server->bluetoothUuid();
    }

    public function registerRoute(
        string $routeId,
        string $displayName,
        NetworkRouteKind $kind,
        string $targetHost,
        int $targetPort,
        string $transport = 'tcp',
    ): NetworkRouteDescriptor {
        return $this->server->registerRoute($routeId, $displayName, $kind, $targetHost, $targetPort, $transport);
    }

    public function registerPeripheralRoute(
        string $routeId,
        string $presetName,
        string $targetHost = '127.0.0.1',
        ?int $portOverride = null,
        ?string $displayName = null,
    ): NetworkRouteDescriptor {
        return $this->server->registerPeripheralRoute($routeId, $presetName, $targetHost, $portOverride, $displayName);
    }

    public function registerFahControlRoute(string $routeId = 'fah-bastet', int $port = 7396): NetworkRouteDescriptor
    {
        return $this->server->registerFahControlRoute($routeId, $port);
    }

    public function attachTunAdapter(TunAdapterInterface $tun): void
    {
        $this->server->attachTunAdapter($tun);
    }

    public function tunAdapter(): ?TunAdapterInterface
    {
        return $this->server->tunAdapter();
    }

    /**
     * @return list<NetworkRouteDescriptor>
     */
    public function routes(): array
    {
        return $this->server->routes();
    }

    public function setHostEnvironmentState(bool $onBattery, int $batteryPercent = 100, bool $onMeteredNetwork = false): void
    {
        $this->server->setHostEnvironmentState($onBattery, $batteryPercent, $onMeteredNetwork);
    }

    public function exitDescriptor(): NetworkExitDescriptor
    {
        return $this->server->exitDescriptor();
    }

    public function activeStreams(): int
    {
        return $this->server->activeStreams();
    }

    public function activePeers(): int
    {
        return $this->server->activePeers();
    }

    public function panicCloseAllStreams(): void
    {
        $this->server->panicCloseAllStreams();
    }

    public function close(): void
    {
        $this->server->close();
    }

    /**
     * @return array<string, mixed>
     */
    public function status(): array
    {
        return [
            'listening_tcp' => $this->server->address() !== null,
            'listening_tls' => $this->server->tlsAddress() !== null,
            'listening_bluetooth' => $this->server->bluetoothBridgeRunning(),
            'bluetooth_uuid' => $this->server->bluetoothUuid(),
            'active_peers' => $this->server->activePeers(),
            'active_streams' => $this->server->activeStreams(),
            'bytes_tx' => $this->server->bytesTx(),
            'bytes_rx' => $this->server->bytesRx(),
            'vpn_attached' => $this->server->tunAdapter() !== null,
            'vpn_dropped_packets' => $this->server->vpnDroppedPackets(),
            'vpn_drop_breakdown' => $this->server->vpnDropBreakdown(),
            'routes' => array_map(static fn (NetworkRouteDescriptor $r): array => $r->toArray(), $this->server->routes()),
            'exit' => $this->server->exitDescriptor()->toArray(),
        ];
    }
}
