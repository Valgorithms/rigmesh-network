<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Tunnel;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\Failover\PathConnector;
use Valgorithms\Rigmesh\Network\Profile\TrafficProfileConfig;
use Valgorithms\Rigmesh\Network\Protocol\NetControlFrame;
use Valgorithms\Rigmesh\Protocol\Enum\CipherSuite;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SecureSession;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\Mux\MuxStream;
use Valgorithms\Rigmesh\Transport\Mux\StreamMultiplexer;

use function React\Promise\reject;

/**
 * Persistent mutually-authenticated AEAD + StreamMultiplexer client session to a single Rigmesh peer.
 *
 * Connects using PathConnector's fallback ladder (Direct LAN -> Direct WAN -> TLS 1.3 -> Relay),
 * negotiates cipher suite & traffic padding via RIGMESH-HS-V2, runs periodic NAT keepalives and
 * forward-secret rekeying, and multiplexes N logical tunnel/proxy streams over one session.
 */
final class MultiplexedTunnelClient
{
    private readonly LoopInterface $loop;
    private readonly PathConnector $pathConnector;
    private readonly FrameCodec $codec;
    private readonly TrafficProfileConfig $profileConfig;
    private readonly float $handshakeTimeoutSeconds;
    private readonly float $openStreamTimeoutSeconds;
    private readonly int $maxMissedKeepalives;
    private readonly float $keepaliveIntervalSeconds;

    private ?ConnectionInterface $conn = null;
    private ?SecureSession $txSession = null;
    private ?SecureSession $rxSession = null;
    private ?StreamMultiplexer $mux = null;
    private ?NetworkPathKind $activePathKind = null;
    private ?TimerInterface $keepaliveTimer = null;
    private ?TimerInterface $handshakeTimer = null;
    private int $keepaliveSeq = 0;
    private int $missedKeepalives = 0;
    private int $rekeyEpoch = 0;
    private bool $rekeyPending = false;
    private int $bytesTx = 0;
    private int $bytesRx = 0;
    private bool $closed = false;

    /** @var PromiseInterface<self>|null */
    private ?PromiseInterface $connectPromise = null;

    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        /** @var list<PathCandidate> */
        private readonly array $candidates,
        TrafficProfile $profile = TrafficProfile::Auto,
        ?LoopInterface $loop = null,
        ?PathConnector $pathConnector = null,
        ?FrameCodec $codec = null,
        float $handshakeTimeoutSeconds = 5.0,
        float $openStreamTimeoutSeconds = 10.0,
        int $maxMissedKeepalives = 3,
        ?float $keepaliveIntervalSeconds = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->pathConnector = $pathConnector ?? new PathConnector($this->loop);
        $this->codec = $codec ?? new FrameCodec();
        $this->profileConfig = TrafficProfileConfig::forProfile($profile);
        $this->handshakeTimeoutSeconds = max(0.05, $handshakeTimeoutSeconds);
        $this->openStreamTimeoutSeconds = max(0.05, $openStreamTimeoutSeconds);
        $this->maxMissedKeepalives = max(1, $maxMissedKeepalives);
        $this->keepaliveIntervalSeconds = $keepaliveIntervalSeconds !== null
            ? max(0.0, $keepaliveIntervalSeconds)
            : (float) $this->profileConfig->keepaliveSeconds;
    }

    public function isReady(): bool
    {
        return !$this->closed && $this->txSession !== null && $this->rxSession !== null && $this->mux !== null;
    }

    public function activeCipherSuite(): ?CipherSuite
    {
        return $this->txSession?->cipherSuite;
    }

    public function activePaddingBucketBytes(): int
    {
        return $this->txSession?->paddingBucketBytes ?? 0;
    }

    public function activePathKind(): ?NetworkPathKind
    {
        return $this->activePathKind;
    }

    public function remotePeerId(): ?string
    {
        return $this->txSession?->remotePeerId;
    }

    public function rekeyEpoch(): int
    {
        return $this->rekeyEpoch;
    }

    public function bytesTx(): int
    {
        return $this->bytesTx;
    }

    public function bytesRx(): int
    {
        return $this->bytesRx;
    }

    public function activeStreamCount(): int
    {
        return $this->mux?->activeStreamCount() ?? 0;
    }

    /**
     * Establish (or reuse) the authenticated AEAD+Mux session over the ordered candidate fallback ladder.
     *
     * @return PromiseInterface<self>
     */
    public function connect(): PromiseInterface
    {
        if ($this->closed) {
            return reject(new RuntimeException('MultiplexedTunnelClient is closed.'));
        }
        if ($this->connectPromise !== null) {
            return $this->connectPromise;
        }

        /** @var Deferred<self> $deferred */
        $deferred = new Deferred();
        $this->connectPromise = $deferred->promise();

        $this->pathConnector->connectWithFallback($this->candidates)->then(
            function (array $result) use ($deferred): void {
                if ($this->closed) {
                    $result['connection']->close();
                    $deferred->reject(new RuntimeException('Client closed during connect.'));

                    return;
                }

                /** @var ConnectionInterface $conn */
                $conn = $result['connection'];
                /** @var PathCandidate $candidate */
                $candidate = $result['candidate'];
                $this->conn = $conn;
                $this->activePathKind = $candidate->kind;

                $buffer = '';
                $handshake = new SessionHandshake(
                    identity: $this->identity,
                    trustStore: $this->trustStore,
                    isServer: false,
                    preferredCiphers: $this->profileConfig->preferredCiphers,
                    paddingBucketBytes: $this->profileConfig->paddingBucketBytes,
                );
                $settled = false;

                $fail = function (string $reason) use (&$settled, $deferred): void {
                    $shouldReject = !$settled;
                    $settled = true;
                    $this->resetTransportState();
                    if ($shouldReject) {
                        $deferred->reject(new RuntimeException($reason));
                    }
                };

                $this->handshakeTimer = $this->loop->addTimer($this->handshakeTimeoutSeconds, function () use ($fail): void {
                    $this->handshakeTimer = null;
                    if ($this->rxSession === null) {
                        $fail('Handshake timed out.');
                    }
                });

                $conn->on('close', static function () use ($fail): void {
                    $fail('Peer transport closed.');
                });
                $conn->on('error', static function (Throwable $e) use ($fail): void {
                    $fail('Peer transport error: ' . PrivacySanitizer::sanitizeString($e->getMessage()));
                });

                $conn->on('data', function (string $chunk) use (&$buffer, $handshake, &$settled, $deferred, $fail): void {
                    if ($this->closed) {
                        return;
                    }
                    $buffer .= $chunk;
                    try {
                        $frames = $this->codec->drain($buffer);
                    } catch (Throwable $e) {
                        $fail('Corrupt RM01 frame: ' . $e->getMessage());

                        return;
                    }

                    foreach ($frames as $frame) {
                        if ($this->rxSession === null) {
                            if (($frame->header['op'] ?? '') !== 'handshake_hello') {
                                $fail((string) ($frame->header['error'] ?? 'Handshake rejected by peer.'));

                                return;
                            }
                            try {
                                $established = $handshake->complete($frame->header);
                                $this->txSession = $established;
                                $this->rxSession = $established;
                                if ($this->handshakeTimer !== null) {
                                    $this->loop->cancelTimer($this->handshakeTimer);
                                    $this->handshakeTimer = null;
                                }
                            } catch (Throwable $e) {
                                $fail('Handshake verification failed: ' . PrivacySanitizer::sanitizeString($e->getMessage()));

                                return;
                            }

                            $this->mux = new StreamMultiplexer(
                                isClient: true,
                                sendBytes: function (string $muxBytes): void {
                                    if (!$this->closed && $muxBytes !== '') {
                                        $this->bytesTx += strlen($muxBytes);
                                        $this->sendEncrypted(new Frame(['op' => NetControlFrame::OP_MUX_DATA], $muxBytes));
                                    }
                                },
                            );
                            $this->startKeepaliveTimer();

                            if (!$settled) {
                                $settled = true;
                                $deferred->resolve($this);
                            }
                            continue;
                        }

                        if (($frame->header['op'] ?? '') !== 'aead') {
                            $fail('Unexpected plaintext frame after handshake.');

                            return;
                        }

                        try {
                            $inner = $this->codec->decodeSingle($this->rxSession->decrypt($frame->payload));
                        } catch (Throwable $e) {
                            $fail('AEAD decryption failed: ' . $e->getMessage());

                            return;
                        }

                        $this->missedKeepalives = 0;
                        $op = (string) ($inner->header['op'] ?? '');
                        if ($op === NetControlFrame::OP_MUX_DATA) {
                            $this->bytesRx += strlen($inner->payload);
                            try {
                                $this->mux?->feedBytes($inner->payload);
                            } catch (Throwable $e) {
                                $fail('Multiplexer framing error: ' . $e->getMessage());

                                return;
                            }
                        } elseif ($op === NetControlFrame::OP_KEEPALIVE) {
                            $this->sendEncrypted(NetControlFrame::keepaliveAck((int) ($inner->header['seq'] ?? 0)));
                        } elseif ($op === NetControlFrame::OP_KEEPALIVE_ACK) {
                            // Keepalive acknowledged ($missedKeepalives already reset).
                        } elseif ($op === NetControlFrame::OP_REKEY_ACK) {
                            $epoch = (int) ($inner->header['epoch'] ?? 0);
                            if (!$this->rekeyPending || $epoch !== $this->rekeyEpoch + 1) {
                                $fail('Invalid rekey acknowledgement epoch.');

                                return;
                            }
                            $this->rxSession = $this->rxSession->rekey($epoch);
                            $this->rekeyEpoch = $epoch;
                            $this->rekeyPending = false;
                        }

                        if (
                            !$this->rekeyPending
                            && $this->rxSession !== null
                            && $this->rxSession->needsRekey($this->profileConfig->rekeyAfterBytes, $this->profileConfig->rekeyAfterPackets)
                        ) {
                            $this->triggerRekey();
                        }
                    }
                });

                $conn->write($this->codec->encode(new Frame(['op' => 'handshake_hello', ...$handshake->createHello()])));
            },
            function (Throwable $e) use ($deferred): void {
                $this->connectPromise = null;
                $deferred->reject($e);
            },
        );

        return $this->connectPromise;
    }

    /**
     * Open a logical multiplexed stream to a target on the remote peer and resolve once net.ready arrives.
     *
     * @return PromiseInterface<array{stream: MuxStream, trailing_bytes: string}>
     */
    public function openRouteStream(
        NetworkRouteKind $kind,
        string $host,
        int $port,
        ?string $routeId = null,
    ): PromiseInterface {
        return $this->connect()->then(function () use ($kind, $host, $port, $routeId): PromiseInterface {
            if ($this->mux === null || $this->txSession === null) {
                return reject(new RuntimeException('Multiplexed session is not connected.'));
            }

            $stream = $this->mux->openStream();
            /** @var Deferred<array{stream: MuxStream, trailing_bytes: string}> $deferred */
            $deferred = new Deferred();
            $ready = false;
            $settled = false;
            $ctrlBuf = '';
            /** @var TimerInterface|null $openTimer */
            $openTimer = null;

            $cancelOpenTimer = function () use (&$openTimer): void {
                if ($openTimer !== null) {
                    $this->loop->cancelTimer($openTimer);
                    $openTimer = null;
                }
            };

            $openTimer = $this->loop->addTimer($this->openStreamTimeoutSeconds, static function () use (&$settled, &$openTimer, $stream, $deferred): void {
                $openTimer = null;
                if (!$settled) {
                    $settled = true;
                    $stream->reset();
                    $deferred->reject(new RuntimeException('Stream open timed out waiting for net.ready.'));
                }
            });

            $stream->onReset(static function () use (&$settled, $cancelOpenTimer, $deferred): void {
                if (!$settled) {
                    $settled = true;
                    $cancelOpenTimer();
                    $deferred->reject(new RuntimeException('Stream reset by peer before ready.'));
                }
            });
            $stream->onClose(static function () use (&$settled, $cancelOpenTimer, $deferred): void {
                if (!$settled) {
                    $settled = true;
                    $cancelOpenTimer();
                    $deferred->reject(new RuntimeException('Stream closed by peer before ready.'));
                }
            });

            $stream->onData(function (string $chunk) use ($stream, &$ready, &$settled, &$ctrlBuf, $cancelOpenTimer, $deferred): void {
                if ($ready || $settled) {
                    return;
                }
                $ctrlBuf .= $chunk;
                try {
                    $reply = NetControlFrame::drainOne($ctrlBuf, $this->codec);
                } catch (Throwable $e) {
                    $settled = true;
                    $cancelOpenTimer();
                    $stream->reset();
                    $deferred->reject(new RuntimeException('Malformed control reply: ' . PrivacySanitizer::sanitizeString($e->getMessage())));

                    return;
                }
                if ($reply === null) {
                    return;
                }

                $op = (string) ($reply->header['op'] ?? '');
                if ($op === NetControlFrame::OP_READY) {
                    $ready = true;
                    $settled = true;
                    $cancelOpenTimer();
                    $trailing = $ctrlBuf;
                    $ctrlBuf = '';
                    $deferred->resolve(['stream' => $stream, 'trailing_bytes' => $trailing]);

                    return;
                }

                $settled = true;
                $cancelOpenTimer();
                $code = (string) ($reply->header['code'] ?? 'policy_denied');
                $msg = (string) ($reply->header['error'] ?? 'Remote peer rejected stream.');
                $stream->close();
                $deferred->reject(new RuntimeException("{$code}: {$msg}"));
            });

            $stream->write($this->codec->encode(NetControlFrame::open($kind, $host, $port, $routeId)));

            return $deferred->promise();
        });
    }

    /**
     * Trigger a race-free directional forward-secret session rekey immediately.
     */
    public function triggerRekey(): void
    {
        if (!$this->isReady() || $this->rekeyPending || $this->txSession === null) {
            return;
        }
        $this->rekeyPending = true;
        $nextEpoch = $this->rekeyEpoch + 1;
        $this->sendEncrypted(NetControlFrame::rekey($nextEpoch));
        // Switch TX immediately so all subsequent outbound frames match the server's new RX epoch.
        $this->txSession = $this->txSession->rekey($nextEpoch);
    }

    public function close(): void
    {
        $this->closed = true;
        $this->resetTransportState();
    }

    private function sendEncrypted(Frame $inner): void
    {
        if ($this->conn === null || $this->txSession === null) {
            return;
        }
        $wire = $this->codec->encode($inner);
        $this->conn->write($this->codec->encode(new Frame(['op' => 'aead'], $this->txSession->encrypt($wire))));

        if (
            !$this->rekeyPending
            && (
                $this->txSession->needsRekey($this->profileConfig->rekeyAfterBytes, $this->profileConfig->rekeyAfterPackets)
                || ($this->rxSession !== null && $this->rxSession->needsRekey($this->profileConfig->rekeyAfterBytes, $this->profileConfig->rekeyAfterPackets))
            )
        ) {
            $this->triggerRekey();
        }
    }

    private function startKeepaliveTimer(): void
    {
        if ($this->keepaliveTimer !== null) {
            $this->loop->cancelTimer($this->keepaliveTimer);
            $this->keepaliveTimer = null;
        }
        if ($this->keepaliveIntervalSeconds <= 0.0) {
            return;
        }
        $this->keepaliveTimer = $this->loop->addPeriodicTimer($this->keepaliveIntervalSeconds, function (): void {
            if (!$this->isReady()) {
                return;
            }
            if ($this->missedKeepalives >= $this->maxMissedKeepalives) {
                $this->resetTransportState();

                return;
            }
            $this->missedKeepalives++;
            $this->sendEncrypted(NetControlFrame::keepalive(++$this->keepaliveSeq));
        });
    }

    private function resetTransportState(): void
    {
        if ($this->handshakeTimer !== null) {
            $this->loop->cancelTimer($this->handshakeTimer);
            $this->handshakeTimer = null;
        }
        if ($this->keepaliveTimer !== null) {
            $this->loop->cancelTimer($this->keepaliveTimer);
            $this->keepaliveTimer = null;
        }
        $this->mux?->closeAll();
        $this->mux = null;
        $this->conn?->close();
        $this->conn = null;
        $this->txSession = null;
        $this->rxSession = null;
        $this->activePathKind = null;
        $this->connectPromise = null;
        $this->rekeyEpoch = 0;
        $this->rekeyPending = false;
        $this->missedKeepalives = 0;
    }
}
