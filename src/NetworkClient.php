<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network;

use InvalidArgumentException;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Network\Failover\ExitNodePool;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\Failover\PathConnector;
use Valgorithms\Rigmesh\Network\Proxy\HttpConnectProxyServer;
use Valgorithms\Rigmesh\Network\Proxy\Socks5ProxyServer;
use Valgorithms\Rigmesh\Network\Tunnel\MultiplexedTunnelClient;
use Valgorithms\Rigmesh\Network\Vpn\TunAdapterInterface;
use Valgorithms\Rigmesh\Network\Vpn\VpnPacketCodec;
use Valgorithms\Rigmesh\Protocol\Dto\NetworkTunnelDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\CipherSuite;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\ProxyProtocol;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\Mux\MuxStream;

use function React\Promise\reject;

/**
 * Top-level client façade managing persistent multiplexed peer sessions, multi-exit failover
 * (ExitNodePool), loopback port forwards (loopback & LAN peripheral routes), and loopback
 * SOCKS5 / HTTP CONNECT egress proxies.
 */
final class NetworkClient
{
    private const string LOOPBACK = '127.0.0.1';

    private readonly LoopInterface $loop;
    private readonly PathConnector $pathConnector;
    public readonly ExitNodePool $exitPool;

    /** @var array<string, MultiplexedTunnelClient> */
    private array $peerSessions = [];

    /**
     * @var array<string, array{
     *   id: string,
     *   kind: NetworkRouteKind,
     *   proxy_protocol: ?ProxyProtocol,
     *   local_port: int,
     *   peer_id: string,
     *   route_id: ?string,
     *   profile: TrafficProfile,
     *   created_unix: int,
     *   closer: callable(): void,
     *   active_count: callable(): int
     * }>
     */
    private array $listeners = [];

    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        ?LoopInterface $loop = null,
        ?PathConnector $pathConnector = null,
        ?ExitNodePool $exitPool = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->pathConnector = $pathConnector ?? new PathConnector($this->loop);
        $this->exitPool = $exitPool ?? new ExitNodePool();
    }

    /**
     * Register a paired peer and its ordered connectivity candidates (direct LAN, WAN, TLS, relay).
     *
     * @param list<PathCandidate> $candidates
     */
    public function registerPeer(
        string $peerId,
        array $candidates,
        int $priority = 100,
        bool $onBattery = false,
        bool $onMetered = false,
    ): void {
        $this->exitPool->registerPeer($peerId, $candidates, $priority, $onBattery, $onMetered);
    }

    /**
     * Open a loopback-only local TCP port forward to a peer's loopback service or allowlisted LAN route.
     */
    public function openPortForward(
        string $peerId,
        int $localPort,
        NetworkRouteKind $kind,
        string $remoteHost = '127.0.0.1',
        int $remotePort = 0,
        ?string $routeId = null,
        TrafficProfile $profile = TrafficProfile::Auto,
        string $bindHost = self::LOOPBACK,
    ): NetworkTunnelDescriptor {
        if ($bindHost !== self::LOOPBACK) {
            throw new InvalidArgumentException('Port forward listeners must bind 127.0.0.1 (loopback only).');
        }
        if ($localPort < 0 || $localPort > 65535) {
            throw new InvalidArgumentException('localPort must be 0-65535.');
        }

        $server = new SocketServer(self::LOOPBACK . ':' . $localPort, [], $this->loop);
        $boundPort = (int) parse_url((string) $server->getAddress(), PHP_URL_PORT);
        $id = 'net-fwd-' . bin2hex(random_bytes(6));
        /** @var array<int, ConnectionInterface> $sockets */
        $sockets = [];

        $server->on('connection', function (ConnectionInterface $local) use (
            &$sockets,
            $peerId,
            $kind,
            $remoteHost,
            $remotePort,
            $routeId,
            $profile,
        ): void {
            $sockId = spl_object_id($local);
            $sockets[$sockId] = $local;
            $early = '';
            $localEof = false;
            $closed = false;
            /** @var MuxStream|null $muxStream */
            $muxStream = null;

            $cleanup = static function () use (&$closed, &$sockets, $sockId, $local, &$muxStream): void {
                if ($closed) {
                    return;
                }
                $closed = true;
                unset($sockets[$sockId]);
                if ($muxStream !== null && !$muxStream->isClosed()) {
                    $muxStream->close();
                }
                $muxStream = null;
                $local->close();
            };

            $local->on('data', static function (string $chunk) use (&$closed, &$early, &$muxStream, $cleanup): void {
                if ($closed || $chunk === '') {
                    return;
                }
                if ($muxStream !== null) {
                    try {
                        $muxStream->write($chunk);
                    } catch (Throwable) {
                        $cleanup();
                    }

                    return;
                }
                if (strlen($early) + strlen($chunk) > 262_144) {
                    $cleanup();

                    return;
                }
                $early .= $chunk;
            });
            $local->on('end', static function () use (&$localEof, &$muxStream): void {
                $localEof = true;
                if ($muxStream !== null && !$muxStream->isLocalClosed()) {
                    $muxStream->close();
                }
            });
            $local->on('close', $cleanup);
            $local->on('error', $cleanup);

            $this->openStreamOnPeer($peerId, $kind, $remoteHost, $remotePort, $routeId, $profile)->then(
                static function (array $opened) use ($local, &$early, &$localEof, &$closed, &$muxStream, $cleanup): void {
                    if ($closed) {
                        $opened['stream']->close();

                        return;
                    }
                    /** @var MuxStream $stream */
                    $stream = $opened['stream'];
                    $muxStream = $stream;

                    $stream->onData(static function (string $data) use ($local, &$closed): void {
                        if (!$closed && $data !== '') {
                            $local->write($data);
                        }
                    });
                    $stream->onClose(static function () use ($local, &$closed): void {
                        if (!$closed) {
                            $local->end();
                        }
                    });
                    $stream->onReset($cleanup);

                    if (($opened['trailing_bytes'] ?? '') !== '') {
                        $local->write($opened['trailing_bytes']);
                    }
                    if ($stream->isReset()) {
                        $cleanup();

                        return;
                    }
                    if ($early !== '') {
                        try {
                            $stream->write($early);
                        } catch (Throwable) {
                            $cleanup();

                            return;
                        }
                        $early = '';
                    }
                    if ($localEof && !$stream->isLocalClosed()) {
                        $stream->close();
                    }
                    if ($stream->isRemoteClosed() && !$closed) {
                        $local->end();
                    }
                },
                $cleanup,
            );
        });

        $created = time();
        $this->listeners[$id] = [
            'id' => $id,
            'kind' => $kind,
            'proxy_protocol' => null,
            'local_port' => $boundPort,
            'peer_id' => $peerId,
            'route_id' => $routeId,
            'profile' => $profile,
            'created_unix' => $created,
            'closer' => static function () use ($server, &$sockets): void {
                $server->close();
                foreach ($sockets as $s) {
                    $s->close();
                }
                $sockets = [];
            },
            'active_count' => static function () use (&$sockets): int {
                return count($sockets);
            },
        ];

        return $this->descriptorFor($id);
    }

    /**
     * Start a loopback-only SOCKS5 or HTTP CONNECT exit proxy backed by ExitNodePool failover.
     */
    public function startProxy(
        ProxyProtocol $protocol,
        int $localPort = 0,
        ?string $pinnedPeerId = null,
        TrafficProfile $profile = TrafficProfile::Auto,
    ): NetworkTunnelDescriptor {
        $opener = function (NetworkRouteKind $kind, string $host, int $port) use ($pinnedPeerId, $profile): PromiseInterface {
            if ($pinnedPeerId !== null && $pinnedPeerId !== '') {
                return $this->openStreamOnPeer($pinnedPeerId, $kind, $host, $port, null, $profile);
            }

            return $this->openStreamWithFailover($kind, $host, $port, $profile);
        };

        if ($protocol === ProxyProtocol::Socks5) {
            $proxy = new Socks5ProxyServer($opener, $this->loop);
        } else {
            $proxy = new HttpConnectProxyServer($opener, $this->loop);
        }

        $proxy->listen($localPort);
        $id = 'net-proxy-' . $protocol->value . '-' . bin2hex(random_bytes(5));
        $targetPeer = $pinnedPeerId ?? ($this->exitPool->selectPeer() ?? 'auto-pool');

        $this->listeners[$id] = [
            'id' => $id,
            'kind' => NetworkRouteKind::InternetProxy,
            'proxy_protocol' => $protocol,
            'local_port' => $proxy->localPort(),
            'peer_id' => $targetPeer,
            'route_id' => null,
            'profile' => $profile,
            'created_unix' => time(),
            'closer' => static function () use ($proxy): void {
                $proxy->close();
            },
            'active_count' => static function () use ($proxy): int {
                return $proxy->activeConnections();
            },
        ];

        return $this->descriptorFor($id);
    }

    /**
     * Establish a Phase 2 L3 VPN exit tunnel bridging a local TunAdapterInterface to a remote peer.
     *
     * @return PromiseInterface<NetworkTunnelDescriptor>
     */
    public function startVpnTunnel(
        TunAdapterInterface $localTun,
        ?string $pinnedPeerId = null,
        TrafficProfile $profile = TrafficProfile::Auto,
    ): PromiseInterface {
        $openPromise = ($pinnedPeerId !== null && $pinnedPeerId !== '')
            ? $this->openStreamOnPeer($pinnedPeerId, NetworkRouteKind::VpnExit, '', 0, null, $profile)
            : $this->openStreamWithFailover(NetworkRouteKind::VpnExit, '', 0, $profile);

        return $openPromise->then(function (array $opened) use ($localTun, $pinnedPeerId, $profile): NetworkTunnelDescriptor {
            /** @var MuxStream $stream */
            $stream = $opened['stream'];
            $mtu = $localTun->mtu();
            $recvBuf = (string) ($opened['trailing_bytes'] ?? '');
            $closed = false;
            $active = 1;
            $id = 'net-vpn-' . bin2hex(random_bytes(5));
            $targetPeer = $pinnedPeerId ?? ($this->exitPool->activePeerId() ?? 'auto-pool');

            $deliverDownlink = static function (string $bytes) use (&$recvBuf, $localTun, $mtu, $stream, &$closed): void {
                if ($closed || $bytes === '') {
                    return;
                }
                $recvBuf .= $bytes;
                try {
                    $packets = VpnPacketCodec::drain($recvBuf, $mtu);
                } catch (Throwable) {
                    $closed = true;
                    $stream->reset();

                    return;
                }
                foreach ($packets as $pkt) {
                    try {
                        $localTun->writePacket($pkt);
                    } catch (Throwable) {
                        $closed = true;
                        $stream->reset();

                        return;
                    }
                }
            };

            $localTun->onPacket(static function (string $rawIpPacket) use ($stream, $mtu, &$closed): void {
                if ($closed || $stream->isLocalClosed() || $stream->isReset()) {
                    return;
                }
                if (strlen($rawIpPacket) < 1 || strlen($rawIpPacket) > $mtu) {
                    return;
                }
                try {
                    $stream->write(VpnPacketCodec::encode($rawIpPacket, $mtu));
                } catch (Throwable) {
                    $closed = true;
                }
            });

            $stream->onData($deliverDownlink);
            $stream->onClose(static function () use (&$closed, &$active): void {
                $closed = true;
                $active = 0;
            });
            $stream->onReset(static function () use (&$closed, &$active): void {
                $closed = true;
                $active = 0;
            });

            if ($recvBuf !== '') {
                $initial = $recvBuf;
                $recvBuf = '';
                $deliverDownlink($initial);
            }

            $this->listeners[$id] = [
                'id' => $id,
                'kind' => NetworkRouteKind::VpnExit,
                'proxy_protocol' => null,
                'local_port' => 0,
                'peer_id' => $targetPeer,
                'route_id' => null,
                'profile' => $profile,
                'created_unix' => time(),
                'closer' => static function () use (&$closed, &$active, $stream): void {
                    $closed = true;
                    $active = 0;
                    if (!$stream->isClosed()) {
                        $stream->close();
                    }
                },
                'active_count' => static function () use (&$active): int {
                    return $active;
                },
            ];

            return $this->descriptorFor($id);
        });
    }

    public function closeListener(string $tunnelId): bool
    {
        if (!isset($this->listeners[$tunnelId])) {
            return false;
        }
        $entry = $this->listeners[$tunnelId];
        unset($this->listeners[$tunnelId]);
        ($entry['closer'])();

        return true;
    }

    public function closeAll(): void
    {
        foreach (array_keys($this->listeners) as $id) {
            $this->closeListener($id);
        }
        foreach ($this->peerSessions as $session) {
            $session->close();
        }
        $this->peerSessions = [];
    }

    /**
     * @return list<NetworkTunnelDescriptor>
     */
    public function tunnels(): array
    {
        $out = [];
        foreach (array_keys($this->listeners) as $id) {
            $out[] = $this->descriptorFor($id);
        }

        return $out;
    }

    public function sessionFor(string $peerId, ?TrafficProfile $profile = null): ?MultiplexedTunnelClient
    {
        if ($profile !== null) {
            return $this->peerSessions[$this->sessionKey($peerId, $profile)] ?? null;
        }
        $prefix = $peerId . '|';
        foreach ($this->peerSessions as $key => $session) {
            if (str_starts_with($key, $prefix)) {
                return $session;
            }
        }

        return null;
    }

    /**
     * @return array<string, mixed>
     */
    public function status(): array
    {
        return [
            'tunnels' => array_map(static fn (NetworkTunnelDescriptor $d): array => $d->toArray(), $this->tunnels()),
            'exit_pool' => $this->exitPool->summary(),
        ];
    }

    /**
     * Try exit peers in ExitNodePool order, failing over automatically on transport/handshake failures
     * (policy/SSRF denials from a healthy exit peer are NOT blindly retried across other peers).
     *
     * @return PromiseInterface<array{stream: MuxStream, trailing_bytes: string}>
     */
    private function openStreamWithFailover(
        NetworkRouteKind $kind,
        string $host,
        int $port,
        TrafficProfile $profile,
    ): PromiseInterface {
        $peers = $this->exitPool->orderedPeers();
        if ($peers === []) {
            return reject(new RuntimeException('No exit peers registered in ExitNodePool.'));
        }

        return $this->tryPeersSequentially($peers, 0, $kind, $host, $port, $profile);
    }

    /**
     * @param list<string> $peers
     * @return PromiseInterface<array{stream: MuxStream, trailing_bytes: string}>
     */
    private function tryPeersSequentially(
        array $peers,
        int $index,
        NetworkRouteKind $kind,
        string $host,
        int $port,
        TrafficProfile $profile,
    ): PromiseInterface {
        if (!isset($peers[$index])) {
            return reject(new RuntimeException('All exit peers failed.'));
        }
        $peerId = $peers[$index];

        return $this->openStreamOnPeer($peerId, $kind, $host, $port, null, $profile)->then(
            static fn (array $opened): array => $opened,
            function (Throwable $e) use ($peers, $index, $kind, $host, $port, $profile): PromiseInterface {
                $msg = strtolower($e->getMessage());
                if (str_contains($msg, 'policy_denied') || str_contains($msg, 'ssrf_blocked')) {
                    return reject($e);
                }

                return $this->tryPeersSequentially($peers, $index + 1, $kind, $host, $port, $profile);
            },
        );
    }

    /**
     * @return PromiseInterface<array{stream: MuxStream, trailing_bytes: string}>
     */
    private function openStreamOnPeer(
        string $peerId,
        NetworkRouteKind $kind,
        string $host,
        int $port,
        ?string $routeId,
        TrafficProfile $profile,
    ): PromiseInterface {
        $candidates = $this->exitPool->orderedCandidatesFor($peerId, $profile);
        if ($candidates === []) {
            return reject(new RuntimeException("No connectivity candidates registered for peer '{$peerId}'."));
        }

        $sessionKey = $this->sessionKey($peerId, $profile);
        $client = $this->peerSessions[$sessionKey] ?? null;
        if ($client === null) {
            $client = new MultiplexedTunnelClient(
                identity: $this->identity,
                trustStore: $this->trustStore,
                candidates: $candidates,
                profile: $profile,
                loop: $this->loop,
                pathConnector: $this->pathConnector,
            );
            $this->peerSessions[$sessionKey] = $client;
        }

        $startedNs = hrtime(true);

        return $client->openRouteStream($kind, $host, $port, $routeId)->then(
            function (array $opened) use ($peerId, $client, $startedNs): array {
                $rttMs = (hrtime(true) - $startedNs) / 1e6;
                $this->exitPool->recordSuccess(
                    $peerId,
                    $client->activePathKind() ?? NetworkPathKind::DirectLanTcp,
                    $rttMs,
                );

                return $opened;
            },
            function (Throwable $e) use ($peerId, $sessionKey, $client): PromiseInterface {
                $msg = strtolower($e->getMessage());
                if (!str_contains($msg, 'policy_denied') && !str_contains($msg, 'ssrf_blocked')) {
                    $this->exitPool->recordFailure($peerId, PrivacySanitizer::sanitizeString($e->getMessage()));
                    if (!$client->isReady()) {
                        unset($this->peerSessions[$sessionKey]);
                        $client->close();
                    }
                }

                return reject($e);
            },
        );
    }

    private function sessionKey(string $peerId, TrafficProfile $profile): string
    {
        return $peerId . '|' . $profile->value;
    }

    private function descriptorFor(string $id): NetworkTunnelDescriptor
    {
        $entry = $this->listeners[$id];
        $effectivePeer = $entry['peer_id'] === 'auto-pool'
            ? ($this->exitPool->activePeerId() ?? 'auto-pool')
            : $entry['peer_id'];
        $session = $this->sessionFor($effectivePeer, $entry['profile']) ?? $this->sessionFor($effectivePeer);

        return new NetworkTunnelDescriptor(
            tunnelId: $entry['id'],
            kind: $entry['kind'],
            localPort: $entry['local_port'],
            remotePeerId: $effectivePeer,
            proxyProtocol: $entry['proxy_protocol'],
            routeId: $entry['route_id'],
            cipherSuite: $session?->activeCipherSuite() ?? CipherSuite::XChaCha20Poly1305,
            trafficProfile: $entry['profile'],
            activePathKind: $session?->activePathKind() ?? NetworkPathKind::DirectLanTcp,
            failoverCount: $this->exitPool->failoverCount(),
            activeStreams: ($entry['active_count'])(),
            bytesTx: $session?->bytesTx() ?? 0,
            bytesRx: $session?->bytesRx() ?? 0,
            createdUnix: $entry['created_unix'],
        );
    }
}
