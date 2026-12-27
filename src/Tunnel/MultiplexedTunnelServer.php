<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Tunnel;

use InvalidArgumentException;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use React\Socket\SecureServer;
use React\Socket\ServerInterface;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Network\Acl\LanTargetRule;
use Valgorithms\Rigmesh\Network\Acl\TargetAuthorizer;
use Valgorithms\Rigmesh\Network\Bluetooth\NativeBluetoothBridge;
use Valgorithms\Rigmesh\Network\Dns\DnsResolverInterface;
use Valgorithms\Rigmesh\Network\Dns\ReactAsyncDnsResolver;
use Valgorithms\Rigmesh\Network\Failover\TlsCertificateGenerator;
use Valgorithms\Rigmesh\Network\Limiter\TokenBucketLimiter;
use Valgorithms\Rigmesh\Network\Peripheral\PeripheralRoutePreset;
use Valgorithms\Rigmesh\Network\Profile\TrafficProfileConfig;
use Valgorithms\Rigmesh\Network\Protocol\NetControlFrame;
use Valgorithms\Rigmesh\Network\Vpn\IpPacketInspector;
use Valgorithms\Rigmesh\Network\Vpn\TunAdapterInterface;
use Valgorithms\Rigmesh\Network\Vpn\VpnPacketCodec;
use Valgorithms\Rigmesh\Protocol\Dto\NetworkExitDescriptor;
use Valgorithms\Rigmesh\Protocol\Dto\NetworkRouteDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\CipherSuite;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SecureSession;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\BluetoothTransport;
use Valgorithms\Rigmesh\Transport\Mux\MuxStream;
use Valgorithms\Rigmesh\Transport\Mux\StreamMultiplexer;

/**
 * Authenticated, encrypted, multiplexed network tunnel & exit-proxy server.
 *
 * Accepts TCP or outer-TLS 1.3 peer connections, negotiates RIGMESH-HS-V2 (or V1 fallback)
 * cipher suite and bucketed AEAD padding, multiplexes logical streams via StreamMultiplexer,
 * enforces SharePolicy + TargetAuthorizer (loopback, allowlisted LAN, SSRF-guarded internet proxy),
 * enforces TokenBucketLimiter bandwidth caps, and supports instant panicClose() / emergency stop teardown.
 */
final class MultiplexedTunnelServer
{
    private const int PACED_HIGH_WATER_BYTES = 262_144;
    private const int PACED_LOW_WATER_BYTES = 65_536;

    private readonly LoopInterface $loop;
    private readonly ConnectorInterface $dialConnector;
    private readonly FrameCodec $codec;
    private readonly TargetAuthorizer $authorizer;
    private readonly TokenBucketLimiter $limiter;
    private readonly TrafficProfileConfig $profileConfig;
    private readonly float $handshakeTimeoutSeconds;
    private readonly float $openStreamTimeoutSeconds;

    private ?ServerInterface $tcpServer = null;
    private ?ServerInterface $tlsServer = null;
    private ?ServerInterface $btInternalTcpServer = null;
    private ?NativeBluetoothBridge $btBridge = null;
    private bool $bluetoothPanEnabled = false;
    private ?string $ephemeralPemPath = null;

    /** @var array<string, array{descriptor: NetworkRouteDescriptor, host: string, port: int}> */
    private array $routes = [];

    /** @var array<int, ConnectionInterface> */
    private array $peerConnections = [];

    /** @var array<int, ConnectionInterface> */
    private array $targetConnections = [];

    /** @var array<int, StreamMultiplexer> */
    private array $muxers = [];

    private int $activeStreams = 0;
    private int $bytesTx = 0;
    private int $bytesRx = 0;
    private bool $onBattery = false;
    private int $batteryPercent = 100;
    private bool $onMeteredNetwork = false;
    private ?TunAdapterInterface $tunAdapter = null;
    /** @var list<LanTargetRule> */
    private array $lanRules = [];
    /** @var array<int, callable(string): void> */
    private array $vpnStreamSinks = [];
    private bool $tunListenerBound = false;
    private int $vpnDroppedPackets = 0;
    /** @var array<string, int> Sanitized drop counters keyed by code:proto:dst_port (no IPs). */
    private array $vpnDropBreakdown = [];
    private const int MAX_VPN_DROP_KEYS = 64;
    private readonly bool $allowTestNonPublicOverride;

    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        private readonly SharePolicy $policy,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $dialConnector = null,
        ?DnsResolverInterface $dnsResolver = null,
        TrafficProfile $defaultProfile = TrafficProfile::Auto,
        private readonly NetworkScope $incomingScope = NetworkScope::Lan,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        bool $allowTestNonPublicOverride = false,
        ?FrameCodec $codec = null,
        float $handshakeTimeoutSeconds = 5.0,
        float $openStreamTimeoutSeconds = 10.0,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->allowTestNonPublicOverride = $allowTestNonPublicOverride;
        $rules = [];
        foreach ($policy->allowedLanTargets as $spec) {
            $rules[] = LanTargetRule::parse($spec);
        }
        $this->lanRules = $rules;
        // Always dial literal resolved IPs directly with DNS disabled to eliminate TOCTOU DNS rebinding.
        $this->dialConnector = $dialConnector ?? new Connector(['dns' => false, 'timeout' => 5.0], $this->loop);
        $this->codec = $codec ?? new FrameCodec();
        $this->authorizer = new TargetAuthorizer(
            $policy,
            $dnsResolver ?? new ReactAsyncDnsResolver($this->loop),
            $allowTestNonPublicOverride,
        );
        $this->limiter = new TokenBucketLimiter($policy->maxProxyBitrateKbps);
        $this->profileConfig = TrafficProfileConfig::forProfile($defaultProfile);
        $this->handshakeTimeoutSeconds = max(0.25, $handshakeTimeoutSeconds);
        $this->openStreamTimeoutSeconds = max(0.25, $openStreamTimeoutSeconds);
    }

    public function setHostEnvironmentState(bool $onBattery, int $batteryPercent = 100, bool $onMeteredNetwork = false): void
    {
        $this->onBattery = $onBattery;
        $this->batteryPercent = max(0, min(100, $batteryPercent));
        $this->onMeteredNetwork = $onMeteredNetwork;
    }

    /**
     * Register a named route alias (e.g. a LAN printer or local dev service) so clients can open
     * routes by opaque route_id without learning raw host LAN IP addresses.
     */
    public function registerRoute(
        string $routeId,
        string $displayName,
        NetworkRouteKind $kind,
        string $targetHost,
        int $targetPort,
        string $transport = 'tcp',
    ): NetworkRouteDescriptor {
        $cleanId = trim($routeId);
        if ($cleanId === '' || $targetPort < 1 || $targetPort > 65535) {
            throw new InvalidArgumentException('Invalid route_id or targetPort.');
        }

        $desc = new NetworkRouteDescriptor(
            routeId: $cleanId,
            displayName: $displayName,
            kind: $kind,
            transport: $transport,
            port: $targetPort,
            peerId: $this->identity->peerId,
            provenance: Provenance::Measured,
            osEnv: $this->osEnv,
        );
        $this->routes[$cleanId] = [
            'descriptor' => $desc,
            'host' => $targetHost,
            'port' => $targetPort,
        ];

        return $desc;
    }

    /**
     * Register a named peripheral route using a standard PeripheralRoutePreset.
     */
    public function registerPeripheralRoute(
        string $routeId,
        string $presetName,
        string $targetHost = '127.0.0.1',
        ?int $portOverride = null,
        ?string $displayName = null,
    ): NetworkRouteDescriptor {
        $preset = PeripheralRoutePreset::get($presetName);
        if ($preset === null) {
            throw new InvalidArgumentException("Unknown peripheral preset '{$presetName}'.");
        }

        return $this->registerRoute(
            routeId: $routeId,
            displayName: $displayName ?? $preset['display_name'],
            kind: $preset['kind'],
            targetHost: $targetHost,
            targetPort: $portOverride ?? $preset['default_port'],
            transport: $preset['transport'],
        );
    }

    /**
     * Register a loopback-only Folding@home Bastet control route pinned strictly to 127.0.0.1:<port>.
     */
    public function registerFahControlRoute(string $routeId = 'fah-bastet', int $port = 7396): NetworkRouteDescriptor
    {
        if ($port < 1024 || $port > 65535) {
            throw new InvalidArgumentException('Folding@home control port must be between 1024 and 65535.');
        }
        $preset = PeripheralRoutePreset::get('fah_bastet');

        return $this->registerRoute(
            routeId: $routeId,
            displayName: $preset['display_name'] ?? 'Folding@home Bastet Control',
            kind: NetworkRouteKind::Loopback,
            targetHost: '127.0.0.1',
            targetPort: $port,
            transport: $preset['transport'] ?? 'tcp',
        );
    }

    /**
     * Attach an OS-native or in-memory L3 TUN adapter for Phase 2 VPN exit routing.
     */
    public function attachTunAdapter(TunAdapterInterface $tun): void
    {
        $this->tunAdapter = $tun;
        if (!$this->tunListenerBound) {
            $this->tunListenerBound = true;
            $tun->onPacket(function (string $rawIpPacket): void {
                if ($this->policy->isEmergencyStopped()) {
                    return;
                }
                foreach ($this->vpnStreamSinks as $sink) {
                    $sink($rawIpPacket);
                }
            });
        }
    }

    public function tunAdapter(): ?TunAdapterInterface
    {
        return $this->tunAdapter;
    }

    public function vpnDroppedPackets(): int
    {
        return $this->vpnDroppedPackets;
    }

    /**
     * Sanitized IP-free VPN drop counters keyed by `code:proto:dst_port` (bounded to 64 keys + `other`).
     *
     * @return array<string, int>
     */
    public function vpnDropBreakdown(): array
    {
        return $this->vpnDropBreakdown;
    }

    /**
     * @return list<NetworkRouteDescriptor>
     */
    public function routes(): array
    {
        return array_values(array_map(
            static fn (array $entry): NetworkRouteDescriptor => $entry['descriptor'],
            $this->routes,
        ));
    }

    public function listen(string $uri = '127.0.0.1:0'): string
    {
        if ($this->tcpServer !== null) {
            return (string) $this->tcpServer->getAddress();
        }
        $server = new SocketServer($uri, [], $this->loop);
        $server->on('connection', function (ConnectionInterface $conn): void {
            $this->handlePeerConnection($conn);
        });
        $this->tcpServer = $server;

        return (string) $server->getAddress();
    }

    /**
     * Listen with outer TLS 1.3 encapsulation (for public Wi-Fi / strict firewall traversal).
     * Inner mutual Ed25519+X25519 AEAD handshake still authenticates the peer end-to-end.
     */
    public function listenTls(string $uri = '127.0.0.1:0', ?string $pemPath = null): string
    {
        if ($this->tlsServer !== null) {
            return (string) $this->tlsServer->getAddress();
        }
        if ($pemPath === null) {
            $pemPath = TlsCertificateGenerator::createEphemeralPem();
            $this->ephemeralPemPath = $pemPath;
        }
        $raw = new SocketServer($uri, [], $this->loop);
        $secure = new SecureServer($raw, $this->loop, [
            'local_cert' => $pemPath,
            'allow_self_signed' => true,
            'verify_peer' => false,
            'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_3_SERVER | STREAM_CRYPTO_METHOD_TLSv1_2_SERVER,
        ]);
        $secure->on('connection', function (ConnectionInterface $conn): void {
            $this->handlePeerConnection($conn);
        });
        $this->tlsServer = $secure;

        return (string) $secure->getAddress();
    }

    public function address(): ?string
    {
        return $this->tcpServer?->getAddress();
    }

    public function tlsAddress(): ?string
    {
        return $this->tlsServer?->getAddress();
    }

    /**
     * Launch the native C11 `rigmesh_bt_bridge` RFCOMM SPP listener bridged to a dedicated
     * internal loopback socket so Bluetooth peers get full RIGMESH-HS-V2 + AEAD + SharePolicy
     * enforcement under NetworkScope::Bluetooth without exposing extra LAN TCP ports.
     */
    public function listenBluetooth(
        string $btBridgeBinaryPath,
        string $uuid = BluetoothTransport::RIGMESH_SPP_UUID,
        ?int $channel = null,
        string $serviceName = 'Rigmesh Network RFCOMM',
    ): string {
        if ($this->btBridge !== null && $this->btBridge->isServerRunning()) {
            $activeUuid = $this->btBridge->serverUuid() ?? $uuid;

            return 'bt+rfcomm://local?uuid=' . $activeUuid;
        }

        if ($this->btInternalTcpServer === null) {
            $internal = new SocketServer('127.0.0.1:0', [], $this->loop);
            $internal->on('connection', function (ConnectionInterface $conn): void {
                $this->handlePeerConnection($conn, NetworkScope::Bluetooth);
            });
            $this->btInternalTcpServer = $internal;
        }

        $bridge = new NativeBluetoothBridge($btBridgeBinaryPath, $this->loop);
        try {
            $bridge->startServerBridge(
                forwardLoopbackUri: (string) $this->btInternalTcpServer->getAddress(),
                uuid: $uuid,
                channel: $channel,
                serviceName: $serviceName,
            );
        } catch (Throwable $e) {
            $bridge->close();
            $this->btInternalTcpServer->close();
            $this->btInternalTcpServer = null;
            throw $e;
        }

        $this->btBridge = $bridge;

        return 'bt+rfcomm://local?uuid=' . ($bridge->serverUuid() ?? strtolower(trim($uuid)));
    }

    public function enableBluetoothPan(bool $enabled = true): void
    {
        $this->bluetoothPanEnabled = $enabled;
    }

    public function bluetoothBridgeRunning(): bool
    {
        return $this->btBridge !== null && $this->btBridge->isServerRunning();
    }

    public function bluetoothUuid(): ?string
    {
        return $this->btBridge?->serverUuid();
    }

    public function activeStreams(): int
    {
        return $this->activeStreams;
    }

    public function activePeers(): int
    {
        return count($this->peerConnections);
    }

    public function bytesTx(): int
    {
        return $this->bytesTx;
    }

    public function bytesRx(): int
    {
        return $this->bytesRx;
    }

    public function exitDescriptor(): NetworkExitDescriptor
    {
        $paths = [];
        if ($this->tcpServer !== null) {
            $paths[] = NetworkPathKind::DirectLanTcp;
        }
        if ($this->tlsServer !== null) {
            $paths[] = NetworkPathKind::TlsTcp;
        }
        if ($this->bluetoothPanEnabled || $this->incomingScope === NetworkScope::Bluetooth) {
            $paths[] = NetworkPathKind::BluetoothPan;
        }
        if ($this->bluetoothBridgeRunning()) {
            $paths[] = NetworkPathKind::BluetoothRfcomm;
        }
        if ($paths === []) {
            $paths[] = NetworkPathKind::DirectLanTcp;
        }

        return new NetworkExitDescriptor(
            peerId: $this->identity->peerId,
            loopbackTunnelEnabled: $this->policy->allowedTunnelPorts !== [],
            lanForwardEnabled: $this->policy->allowedLanTargets !== [],
            internetProxyEnabled: $this->policy->allowInternetProxy,
            vpnExitEnabled: $this->policy->allowVpnExit,
            supportedCiphers: SecureSession::supportedCipherSuites(),
            supportedPaths: $paths,
            defaultProfile: $this->profileConfig->profile,
            maxBitrateKbps: $this->policy->maxProxyBitrateKbps,
            maxConcurrentStreams: $this->policy->maxConcurrentNetStreams,
            activeStreams: $this->activeStreams,
            onBattery: $this->onBattery,
            onMeteredNetwork: $this->onMeteredNetwork,
            provenance: Provenance::Measured,
            osEnv: $this->osEnv,
        );
    }

    /**
     * Immediately terminate all active proxied streams and peer sessions while keeping listeners closed or ready.
     */
    public function panicCloseAllStreams(): void
    {
        $this->vpnStreamSinks = [];
        foreach ($this->muxers as $mux) {
            $mux->closeAll();
        }
        $this->muxers = [];

        $targets = $this->targetConnections;
        $this->targetConnections = [];
        foreach ($targets as $target) {
            $target->close();
        }

        $peers = $this->peerConnections;
        $this->peerConnections = [];
        foreach ($peers as $peer) {
            $peer->close();
        }

        $this->activeStreams = 0;
    }

    public function close(): void
    {
        $this->panicCloseAllStreams();

        if ($this->tcpServer !== null) {
            $this->tcpServer->close();
            $this->tcpServer = null;
        }
        if ($this->tlsServer !== null) {
            $this->tlsServer->close();
            $this->tlsServer = null;
        }
        if ($this->btBridge !== null) {
            $this->btBridge->close();
            $this->btBridge = null;
        }
        if ($this->btInternalTcpServer !== null) {
            $this->btInternalTcpServer->close();
            $this->btInternalTcpServer = null;
        }
        if ($this->ephemeralPemPath !== null && is_file($this->ephemeralPemPath)) {
            @unlink($this->ephemeralPemPath);
            $this->ephemeralPemPath = null;
        }
    }

    private function handlePeerConnection(ConnectionInterface $conn, ?NetworkScope $scopeOverride = null): void
    {
        if ($this->policy->isEmergencyStopped() || !$this->policy->networkEnabled) {
            $conn->close();

            return;
        }

        $effectiveScope = $scopeOverride ?? $this->incomingScope;

        $connId = spl_object_id($conn);
        $this->peerConnections[$connId] = $conn;

        $buffer = '';
        $handshake = new SessionHandshake(
            identity: $this->identity,
            trustStore: $this->trustStore,
            isServer: true,
            preferredCiphers: $this->profileConfig->preferredCiphers,
            paddingBucketBytes: $this->profileConfig->paddingBucketBytes,
        );
        /** @var SecureSession|null $txSession */
        $txSession = null;
        /** @var SecureSession|null $rxSession */
        $rxSession = null;
        /** @var StreamMultiplexer|null $mux */
        $mux = null;
        $closed = false;
        $rekeyEpoch = 0;
        /** @var TimerInterface|null $handshakeTimer */
        $handshakeTimer = null;

        $cleanup = function () use (&$closed, $connId, $conn, &$mux, &$handshakeTimer): void {
            if ($closed) {
                return;
            }
            $closed = true;
            if ($handshakeTimer !== null) {
                $this->loop->cancelTimer($handshakeTimer);
                $handshakeTimer = null;
            }
            unset($this->peerConnections[$connId], $this->muxers[$connId]);
            $mux?->closeAll();
            $mux = null;
            $conn->close();
        };

        $handshakeTimer = $this->loop->addTimer($this->handshakeTimeoutSeconds, static function () use (&$rxSession, $cleanup): void {
            if ($rxSession === null) {
                $cleanup();
            }
        });

        $sendEncrypted = function (Frame $inner) use ($conn, &$txSession): void {
            if ($txSession === null) {
                return;
            }
            $wire = $this->codec->encode($inner);
            $conn->write($this->codec->encode(new Frame(['op' => 'aead'], $txSession->encrypt($wire))));
        };

        $conn->on('close', $cleanup);
        $conn->on('error', $cleanup);

        $conn->on('data', function (string $chunk) use (
            $conn,
            $connId,
            &$buffer,
            $handshake,
            &$txSession,
            &$rxSession,
            &$mux,
            &$closed,
            &$rekeyEpoch,
            &$handshakeTimer,
            $cleanup,
            $sendEncrypted,
            $effectiveScope,
        ): void {
            if ($closed) {
                return;
            }
            if ($this->policy->isEmergencyStopped()) {
                $cleanup();

                return;
            }

            $buffer .= $chunk;
            try {
                $frames = $this->codec->drain($buffer);
            } catch (Throwable) {
                $cleanup();

                return;
            }

            foreach ($frames as $frame) {
                if ($closed) {
                    return;
                }

                if ($rxSession === null) {
                    if (($frame->header['op'] ?? '') !== 'handshake_hello') {
                        $conn->end($this->codec->encode(new Frame(['op' => 'handshake_error', 'error' => 'handshake required'])));
                        $cleanup();

                        return;
                    }
                    try {
                        $established = $handshake->complete($frame->header);
                        $txSession = $established;
                        $rxSession = $established;
                        if ($handshakeTimer !== null) {
                            $this->loop->cancelTimer($handshakeTimer);
                            $handshakeTimer = null;
                        }
                        $conn->write($this->codec->encode(new Frame(['op' => 'handshake_hello', ...$handshake->createHello()])));
                    } catch (Throwable $e) {
                        $conn->end($this->codec->encode(new Frame([
                            'op' => 'handshake_error',
                            'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                        ])));
                        $cleanup();

                        return;
                    }

                    $remotePeerId = $established->remotePeerId;
                    $peerBackpressure = (object) ['queuedBytes' => 0, 'paused' => false];
                    $mux = new StreamMultiplexer(
                        isClient: false,
                        sendBytes: static function (string $muxBytes) use (&$closed, $sendEncrypted): void {
                            if (!$closed && $muxBytes !== '') {
                                $sendEncrypted(new Frame(['op' => NetControlFrame::OP_MUX_DATA], $muxBytes));
                            }
                        },
                        onStream: function (MuxStream $stream) use ($remotePeerId, $conn, $peerBackpressure, $effectiveScope): void {
                            $this->handleMuxStream($stream, $remotePeerId, $conn, $peerBackpressure, $effectiveScope);
                        },
                        maxConcurrentStreams: max(1, $this->policy->maxConcurrentNetStreams),
                    );
                    $this->muxers[$connId] = $mux;
                    continue;
                }

                if (($frame->header['op'] ?? '') !== 'aead') {
                    $cleanup();

                    return;
                }

                try {
                    $inner = $this->codec->decodeSingle($rxSession->decrypt($frame->payload));
                } catch (Throwable) {
                    $cleanup();

                    return;
                }

                $op = (string) ($inner->header['op'] ?? '');
                if ($op === NetControlFrame::OP_MUX_DATA) {
                    try {
                        $mux?->feedBytes($inner->payload);
                    } catch (Throwable) {
                        $cleanup();

                        return;
                    }
                } elseif ($op === NetControlFrame::OP_KEEPALIVE) {
                    $sendEncrypted(NetControlFrame::keepaliveAck((int) ($inner->header['seq'] ?? 0)));
                } elseif ($op === NetControlFrame::OP_REKEY) {
                    $epoch = (int) ($inner->header['epoch'] ?? 0);
                    if ($epoch <= $rekeyEpoch) {
                        $cleanup();

                        return;
                    }
                    $rekeyEpoch = $epoch;
                    // Client already switched its TX epoch; switch server RX now, send ack under old TX, then switch server TX.
                    $rxSession = $rxSession->rekey($epoch);
                    $sendEncrypted(NetControlFrame::rekeyAck($epoch));
                    $txSession = $txSession?->rekey($epoch);
                } else {
                    $cleanup();

                    return;
                }
            }
        });
    }

    /**
     * @param object{queuedBytes: int, paused: bool} $peerBackpressure
     */
    private function handleMuxStream(
        MuxStream $stream,
        string $remotePeerId,
        ConnectionInterface $peerConn,
        object $peerBackpressure,
        ?NetworkScope $effectiveScope = null,
    ): void {
        $resolvedScope = $effectiveScope ?? $this->incomingScope;
        $this->activeStreams++;
        $streamClosed = false;
        $opening = false;
        $ready = false;
        $remoteEof = false;
        $openBuffer = '';
        $earlyAppBytes = '';
        /** @var ConnectionInterface|null $target */
        $target = null;

        // Per-direction strict-FIFO paced write queues so TokenBucketLimiter never reorders TCP bytes
        // or sends EOF before buffered chunks finish draining.
        /** @var list<string> $rxQueue */
        $rxQueue = [];
        $rxQueuedBytes = 0;
        /** @var TimerInterface|null $rxTimer */
        $rxTimer = null;
        $rxEofPending = false;
        /** @var TimerInterface|null $openTimer */
        $openTimer = null;

        /** @var list<string> $txQueue */
        $txQueue = [];
        $txQueuedBytes = 0;
        /** @var TimerInterface|null $txTimer */
        $txTimer = null;
        $txEofPending = false;
        $targetClosed = false;
        $targetPaused = false;

        $releaseRxBytes = static function (int $bytes) use (&$rxQueuedBytes, $peerConn, $peerBackpressure): void {
            if ($bytes <= 0) {
                return;
            }
            $rxQueuedBytes = max(0, $rxQueuedBytes - $bytes);
            $peerBackpressure->queuedBytes = max(0, $peerBackpressure->queuedBytes - $bytes);
            if ($peerBackpressure->paused && $peerBackpressure->queuedBytes <= self::PACED_LOW_WATER_BYTES) {
                $peerBackpressure->paused = false;
                $peerConn->resume();
            }
        };

        $enqueueRx = static function (string $chunk) use (&$rxQueue, &$rxQueuedBytes, $peerConn, $peerBackpressure): void {
            $len = strlen($chunk);
            $rxQueue[] = $chunk;
            $rxQueuedBytes += $len;
            $peerBackpressure->queuedBytes += $len;
            if (!$peerBackpressure->paused && $peerBackpressure->queuedBytes >= self::PACED_HIGH_WATER_BYTES) {
                $peerBackpressure->paused = true;
                $peerConn->pause();
            }
        };

        $cleanup = function () use (
            &$streamClosed,
            $stream,
            &$target,
            &$openTimer,
            &$rxTimer,
            &$txTimer,
            &$rxQueue,
            &$rxQueuedBytes,
            &$txQueue,
            &$txQueuedBytes,
            $releaseRxBytes,
        ): void {
            if ($streamClosed) {
                return;
            }
            $streamClosed = true;
            if ($openTimer !== null) {
                $this->loop->cancelTimer($openTimer);
                $openTimer = null;
            }
            if ($rxTimer !== null) {
                $this->loop->cancelTimer($rxTimer);
                $rxTimer = null;
            }
            if ($txTimer !== null) {
                $this->loop->cancelTimer($txTimer);
                $txTimer = null;
            }
            if ($rxQueuedBytes > 0) {
                $releaseRxBytes($rxQueuedBytes);
            }
            $rxQueue = [];
            $txQueue = [];
            $txQueuedBytes = 0;
            $this->activeStreams = max(0, $this->activeStreams - 1);
            if ($target !== null) {
                unset($this->targetConnections[spl_object_id($target)]);
                $target->close();
                $target = null;
            }
            if (!$stream->isClosed()) {
                $stream->close();
            }
        };

        $pumpRx = null;
        $pumpRx = function () use (&$streamClosed, &$target, &$rxQueue, &$rxTimer, &$rxEofPending, $releaseRxBytes, &$pumpRx): void {
            if ($streamClosed || $rxTimer !== null || $target === null) {
                return;
            }
            while ($rxQueue !== []) {
                $chunk = $rxQueue[0];
                $delay = $this->limiter->consume(strlen($chunk));
                if ($delay > 0.0) {
                    $rxTimer = $this->loop->addTimer($delay, static function () use (&$streamClosed, &$target, &$rxQueue, &$rxTimer, $releaseRxBytes, &$pumpRx): void {
                        $rxTimer = null;
                        if ($streamClosed || $target === null || $rxQueue === []) {
                            return;
                        }
                        $head = array_shift($rxQueue);
                        $releaseRxBytes(strlen($head));
                        $target->write($head);
                        $pumpRx();
                    });

                    return;
                }
                array_shift($rxQueue);
                $releaseRxBytes(strlen($chunk));
                $target->write($chunk);
            }
            if ($rxEofPending) {
                $rxEofPending = false;
                $target->end();
            }
        };

        $pumpTx = null;
        $pumpTx = function () use (
            $stream,
            &$streamClosed,
            &$target,
            &$txQueue,
            &$txQueuedBytes,
            &$txTimer,
            &$txEofPending,
            &$targetClosed,
            &$targetPaused,
            &$pumpTx,
            $cleanup,
        ): void {
            if ($streamClosed || $txTimer !== null) {
                return;
            }
            $deliver = static function (string $chunk) use ($stream, &$streamClosed, &$target, &$txQueuedBytes, &$targetPaused): bool {
                $txQueuedBytes = max(0, $txQueuedBytes - strlen($chunk));
                if ($targetPaused && $target !== null && $txQueuedBytes <= self::PACED_LOW_WATER_BYTES) {
                    $targetPaused = false;
                    $target->resume();
                }
                if ($streamClosed || $stream->isLocalClosed() || $stream->isReset()) {
                    return false;
                }
                try {
                    $stream->write($chunk);
                } catch (Throwable) {
                    return false;
                }

                return true;
            };

            while ($txQueue !== []) {
                $chunk = $txQueue[0];
                $delay = $this->limiter->consume(strlen($chunk));
                if ($delay > 0.0) {
                    $txTimer = $this->loop->addTimer($delay, static function () use (&$streamClosed, &$txQueue, &$txTimer, $deliver, &$pumpTx): void {
                        $txTimer = null;
                        if ($streamClosed || $txQueue === []) {
                            return;
                        }
                        $head = array_shift($txQueue);
                        if ($deliver($head)) {
                            $pumpTx();
                        }
                    });

                    return;
                }
                array_shift($txQueue);
                if (!$deliver($chunk)) {
                    return;
                }
            }
            if ($txEofPending) {
                $txEofPending = false;
                if (!$streamClosed && !$stream->isLocalClosed() && !$stream->isReset()) {
                    $stream->close();
                }
                if ($targetClosed) {
                    $cleanup();
                }
            }
        };

        $failStream = function (string $code, string $message) use ($stream, $cleanup): void {
            if (!$stream->isClosed() && !$stream->isLocalClosed()) {
                try {
                    $stream->write($this->codec->encode(NetControlFrame::error($code, $message)));
                } catch (Throwable) {
                    // Stream already torn down.
                }
            }
            $cleanup();
        };

        $openTimer = $this->loop->addTimer($this->openStreamTimeoutSeconds, static function () use (&$opening, &$ready, &$openTimer, $failStream): void {
            $openTimer = null;
            if (!$opening && !$ready) {
                $failStream('open_timeout', 'Timed out waiting for net.open control frame.');
            }
        });

        $stream->onReset($cleanup);
        $stream->onClose(static function () use (&$remoteEof, &$ready, &$target, &$rxQueue, &$rxTimer, &$rxEofPending): void {
            $remoteEof = true;
            if ($ready && $target !== null) {
                if ($rxQueue !== [] || $rxTimer !== null) {
                    $rxEofPending = true;
                } else {
                    $target->end();
                }
            }
        });

        $stream->onData(function (string $chunk) use (
            $stream,
            $remotePeerId,
            &$streamClosed,
            &$opening,
            &$ready,
            &$remoteEof,
            &$openBuffer,
            &$openTimer,
            &$earlyAppBytes,
            &$target,
            &$rxQueue,
            &$rxEofPending,
            &$txQueue,
            &$txQueuedBytes,
            &$txTimer,
            &$txEofPending,
            &$targetClosed,
            &$targetPaused,
            $enqueueRx,
            $pumpRx,
            $pumpTx,
            $cleanup,
            $failStream,
            $resolvedScope,
        ): void {
            if ($streamClosed || $chunk === '') {
                return;
            }
            if ($this->policy->isEmergencyStopped()) {
                $failStream('policy_denied', 'Emergency stop is active on this host.');

                return;
            }

            if ($ready && $target !== null) {
                $this->bytesRx += strlen($chunk);
                $enqueueRx($chunk);
                $pumpRx();

                return;
            }

            if ($opening) {
                if (strlen($earlyAppBytes) + strlen($chunk) > 262_144) {
                    $failStream('limit_reached', 'Early stream buffer exceeded.');

                    return;
                }
                $earlyAppBytes .= $chunk;

                return;
            }

            $openBuffer .= $chunk;
            try {
                $openFrame = NetControlFrame::drainOne($openBuffer, $this->codec);
            } catch (Throwable) {
                $failStream('policy_denied', 'Malformed net.open control frame.');

                return;
            }
            if ($openFrame === null) {
                return;
            }

            if ($openTimer !== null) {
                $this->loop->cancelTimer($openTimer);
                $openTimer = null;
            }

            if (($openFrame->header['op'] ?? '') !== NetControlFrame::OP_OPEN) {
                $failStream('policy_denied', 'Expected net.open control frame.');

                return;
            }

            // Any bytes trailing the single leading control frame in $openBuffer are early application data.
            if ($openBuffer !== '') {
                if (strlen($earlyAppBytes) + strlen($openBuffer) > 262_144) {
                    $failStream('limit_reached', 'Early stream buffer exceeded.');

                    return;
                }
                $earlyAppBytes .= $openBuffer;
                $openBuffer = '';
            }

            $peer = $this->trustStore->get($remotePeerId);
            if ($peer === null) {
                $failStream('policy_denied', 'Untrusted peer.');

                return;
            }

            $routeId = isset($openFrame->header['route_id']) ? trim((string) $openFrame->header['route_id']) : null;
            if ($routeId !== null && $routeId !== '') {
                if (!isset($this->routes[$routeId])) {
                    $failStream('policy_denied', 'Unknown route_id.');

                    return;
                }
                $route = $this->routes[$routeId];
                $kind = $route['descriptor']->kind;
                $host = $route['host'];
                $port = $route['port'];
            } else {
                $kind = NetworkRouteKind::tryFrom((string) ($openFrame->header['kind'] ?? ''));
                if ($kind === null) {
                    $failStream('policy_denied', 'Unsupported route kind.');

                    return;
                }
                $host = trim((string) ($openFrame->header['host'] ?? ''));
                $port = (int) ($openFrame->header['port'] ?? 0);
            }

            $opening = true;
            if ($kind === NetworkRouteKind::VpnExit) {
                $this->handleVpnExitStream(
                    $peer,
                    $stream,
                    $routeId,
                    $openTimer,
                    $earlyAppBytes,
                    $cleanup,
                    $failStream,
                    $resolvedScope,
                );

                return;
            }
            $this->authorizer->authorize(
                peer: $peer,
                kind: $kind,
                host: $host,
                port: $port,
                runtimeContext: [
                    'active_net_streams' => max(0, $this->activeStreams - 1),
                    'on_battery' => $this->onBattery,
                    'battery_percent' => $this->batteryPercent,
                    'on_metered_network' => $this->onMeteredNetwork,
                    'network_scope' => $resolvedScope,
                ],
            )->then(
                function (array $decision) use (
                    $stream,
                    $routeId,
                    &$streamClosed,
                    &$ready,
                    &$remoteEof,
                    &$earlyAppBytes,
                    &$target,
                    &$rxQueue,
                    &$rxEofPending,
                    &$txQueue,
                    &$txQueuedBytes,
                    &$txTimer,
                    &$txEofPending,
                    &$targetClosed,
                    &$targetPaused,
                    $enqueueRx,
                    $pumpRx,
                    $pumpTx,
                    $cleanup,
                    $failStream,
                ): void {
                    if ($streamClosed) {
                        return;
                    }
                    if (!$decision['allowed'] || $decision['dial_ip'] === null) {
                        $failStream($decision['code'], $decision['reason']);

                        return;
                    }

                    $dialIp = $decision['dial_ip'];
                    $dialUri = str_contains($dialIp, ':')
                        ? "tcp://[{$dialIp}]:{$decision['dial_port']}"
                        : "tcp://{$dialIp}:{$decision['dial_port']}";

                    $this->dialConnector->connect($dialUri)->then(
                        function (ConnectionInterface $conn) use (
                            $stream,
                            $routeId,
                            &$streamClosed,
                            &$ready,
                            &$remoteEof,
                            &$earlyAppBytes,
                            &$target,
                            &$rxQueue,
                            &$rxEofPending,
                            &$txQueue,
                            &$txQueuedBytes,
                            &$txTimer,
                            &$txEofPending,
                            &$targetClosed,
                            &$targetPaused,
                            $enqueueRx,
                            $pumpRx,
                            $pumpTx,
                            $cleanup,
                        ): void {
                            if ($streamClosed || $this->policy->isEmergencyStopped()) {
                                $conn->close();

                                return;
                            }
                            $target = $conn;
                            $this->targetConnections[spl_object_id($conn)] = $conn;
                            $ready = true;

                            $conn->on('data', function (string $data) use (
                                $stream,
                                $conn,
                                &$streamClosed,
                                &$txQueue,
                                &$txQueuedBytes,
                                &$targetPaused,
                                $pumpTx,
                            ): void {
                                if ($streamClosed || $data === '' || $stream->isLocalClosed() || $stream->isReset()) {
                                    return;
                                }
                                if ($this->policy->isEmergencyStopped()) {
                                    $stream->reset();

                                    return;
                                }
                                $len = strlen($data);
                                $this->bytesTx += $len;
                                $txQueue[] = $data;
                                $txQueuedBytes += $len;
                                if (!$targetPaused && $txQueuedBytes >= self::PACED_HIGH_WATER_BYTES) {
                                    $targetPaused = true;
                                    $conn->pause();
                                }
                                $pumpTx();
                            });
                            $conn->on('end', static function () use ($stream, &$streamClosed, &$txQueue, &$txTimer, &$txEofPending): void {
                                if ($streamClosed) {
                                    return;
                                }
                                if ($txQueue !== [] || $txTimer !== null) {
                                    $txEofPending = true;
                                } elseif (!$stream->isLocalClosed()) {
                                    $stream->close();
                                }
                            });
                            $conn->on('close', function () use ($conn, &$streamClosed, &$txQueue, &$txTimer, &$txEofPending, &$targetClosed, $cleanup): void {
                                $targetClosed = true;
                                unset($this->targetConnections[spl_object_id($conn)]);
                                if ($streamClosed) {
                                    return;
                                }
                                if ($txQueue !== [] || $txTimer !== null) {
                                    $txEofPending = true;
                                } else {
                                    $cleanup();
                                }
                            });
                            $conn->on('error', $cleanup);

                            try {
                                $stream->write($this->codec->encode(NetControlFrame::ready($routeId)));
                            } catch (Throwable) {
                                $cleanup();

                                return;
                            }

                            if ($earlyAppBytes !== '') {
                                $this->bytesRx += strlen($earlyAppBytes);
                                $enqueueRx($earlyAppBytes);
                                $earlyAppBytes = '';
                            }
                            if ($remoteEof) {
                                $rxEofPending = true;
                            }
                            if ($rxQueue !== [] || $rxEofPending) {
                                $pumpRx();
                            }
                        },
                        static function (Throwable $_) use (&$streamClosed, $failStream): void {
                            if (!$streamClosed) {
                                $failStream('connect_failed', 'Target service unavailable.');
                            }
                        },
                    );
                },
                static function (Throwable $_) use (&$streamClosed, $failStream): void {
                    if (!$streamClosed) {
                        $failStream('policy_denied', 'Authorization error.');
                    }
                },
            );
        });
    }

    private function handleVpnExitStream(
        \Valgorithms\Rigmesh\Security\TrustedPeer $peer,
        MuxStream $stream,
        ?string $routeId,
        ?TimerInterface &$openTimer,
        string &$earlyAppBytes,
        callable $cleanup,
        callable $failStream,
        ?NetworkScope $effectiveScope = null,
    ): void {
        if ($openTimer !== null) {
            $this->loop->cancelTimer($openTimer);
            $openTimer = null;
        }
        if ($this->tunAdapter === null) {
            $failStream('policy_denied', 'VPN exit TUN adapter is not attached on this host.');

            return;
        }

        $decision = $this->policy->authorize(
            $peer,
            \Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope::NetVpnExit,
            [
                'active_net_streams' => max(0, $this->activeStreams - 1),
                'on_battery' => $this->onBattery,
                'battery_percent' => $this->batteryPercent,
                'on_metered_network' => $this->onMeteredNetwork,
                'network_scope' => $effectiveScope ?? $this->incomingScope,
            ],
        );
        if (!$decision->allowed) {
            $failStream('policy_denied', $decision->reason);

            return;
        }

        $tun = $this->tunAdapter;
        $mtu = $tun->mtu();
        $vpnBuf = '';
        $sinkId = spl_object_id($stream);

        $processBytes = function (string $bytes) use (&$vpnBuf, $tun, $mtu, $stream, $sinkId, $failStream): void {
            if ($this->policy->isEmergencyStopped()) {
                unset($this->vpnStreamSinks[$sinkId]);
                $failStream('policy_denied', 'Emergency stop is active on this host.');

                return;
            }
            $vpnBuf .= $bytes;
            try {
                $packets = VpnPacketCodec::drain($vpnBuf, $mtu);
            } catch (Throwable) {
                unset($this->vpnStreamSinks[$sinkId]);
                $failStream('malformed_packet', 'Invalid VPN packet framing.');

                return;
            }
            foreach ($packets as $pkt) {
                $check = IpPacketInspector::isDestinationAllowed(
                    $pkt,
                    $this->policy,
                    $this->lanRules,
                    $this->allowTestNonPublicOverride,
                );
                if (!$check['allowed']) {
                    $this->vpnDroppedPackets++;
                    $code = $check['code'] !== '' ? $check['code'] : 'denied';
                    $info = $check['info'];
                    if ($info === null) {
                        $dropKey = $code;
                    } else {
                        $protoName = match ($info['protocol']) {
                            IpPacketInspector::PROTO_TCP => 'tcp',
                            IpPacketInspector::PROTO_UDP => 'udp',
                            1 => 'icmp',
                            58 => 'icmpv6',
                            default => 'proto_' . $info['protocol'],
                        };
                        $portLabel = $info['dst_port'] !== null ? (string) $info['dst_port'] : 'none';
                        $dropKey = "{$code}:{$protoName}:{$portLabel}";
                    }
                    if (!isset($this->vpnDropBreakdown[$dropKey]) && count($this->vpnDropBreakdown) >= self::MAX_VPN_DROP_KEYS) {
                        $dropKey = 'other';
                    }
                    $this->vpnDropBreakdown[$dropKey] = ($this->vpnDropBreakdown[$dropKey] ?? 0) + 1;
                    continue;
                }
                $this->bytesRx += strlen($pkt);
                try {
                    $tun->writePacket($pkt);
                } catch (Throwable) {
                    unset($this->vpnStreamSinks[$sinkId]);
                    $stream->reset();

                    return;
                }
            }
        };

        $this->vpnStreamSinks[$sinkId] = function (string $rawIpPacket) use ($stream, $mtu, $sinkId): void {
            if ($this->policy->isEmergencyStopped() || $stream->isLocalClosed() || $stream->isReset()) {
                unset($this->vpnStreamSinks[$sinkId]);

                return;
            }
            if (strlen($rawIpPacket) < 1 || strlen($rawIpPacket) > $mtu) {
                return;
            }
            try {
                $frame = VpnPacketCodec::encode($rawIpPacket, $mtu);
                $this->bytesTx += strlen($rawIpPacket);
                $stream->write($frame);
            } catch (Throwable) {
                unset($this->vpnStreamSinks[$sinkId]);
            }
        };

        $detach = function () use ($sinkId, $cleanup): void {
            unset($this->vpnStreamSinks[$sinkId]);
            $cleanup();
        };
        $stream->onReset($detach);
        $stream->onClose($detach);
        $stream->onData(static function (string $chunk) use ($processBytes): void {
            if ($chunk !== '') {
                $processBytes($chunk);
            }
        });

        try {
            $stream->write($this->codec->encode(NetControlFrame::ready($routeId)));
        } catch (Throwable) {
            $detach();

            return;
        }

        if ($earlyAppBytes !== '') {
            $early = $earlyAppBytes;
            $earlyAppBytes = '';
            $processBytes($early);
        }
    }
}
