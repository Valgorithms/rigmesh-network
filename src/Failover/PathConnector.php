<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Failover;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use React\Socket\SecureConnector;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

use function React\Promise\reject;

/**
 * Walks an ordered fallback ladder of PathCandidates (Direct LAN -> Direct WAN TCP -> Outer TLS 1.3 -> Relay)
 * with bounded per-candidate timeouts, returning the first established ConnectionInterface plus path metadata.
 */
final class PathConnector
{
    private readonly LoopInterface $loop;
    private readonly ConnectorInterface $tcpConnector;

    public function __construct(
        ?LoopInterface $loop = null,
        ?ConnectorInterface $tcpConnector = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->tcpConnector = $tcpConnector ?? new Connector(['dns' => false, 'timeout' => 5.0], $this->loop);
    }

    /**
     * @param list<PathCandidate> $candidates
     * @return PromiseInterface<array{connection: ConnectionInterface, candidate: PathCandidate, rtt_ms: float, attempts: int}>
     */
    public function connectWithFallback(array $candidates): PromiseInterface
    {
        if ($candidates === []) {
            return reject(new RuntimeException('No PathCandidates provided.'));
        }

        return $this->tryCandidate($candidates, 0, []);
    }

    /**
     * @param list<PathCandidate> $candidates
     * @param list<string> $errors
     * @return PromiseInterface<array{connection: ConnectionInterface, candidate: PathCandidate, rtt_ms: float, attempts: int}>
     */
    private function tryCandidate(array $candidates, int $index, array $errors): PromiseInterface
    {
        if (!isset($candidates[$index])) {
            return reject(new RuntimeException(
                'All ' . count($candidates) . ' network path candidates failed: ' . implode('; ', $errors)
            ));
        }

        $candidate = $candidates[$index];
        // DirectWanUdp is handled by WanConnector's datagram layer; skip if passed to stream dialer.
        if ($candidate->kind === NetworkPathKind::DirectWanUdp) {
            $errors[] = 'direct_wan_udp:skipped_for_stream';

            return $this->tryCandidate($candidates, $index + 1, $errors);
        }

        $startedNs = hrtime(true);
        $connector = $this->connectorFor($candidate);
        $dialUri = $this->normalizeDialUri($candidate);

        /** @var Deferred<array{connection: ConnectionInterface, candidate: PathCandidate, rtt_ms: float, attempts: int}> $deferred */
        $deferred = new Deferred();
        $settled = false;
        $pending = $connector->connect($dialUri);

        $timer = $this->loop->addTimer($candidate->timeoutSeconds, function () use (&$settled, $pending, $candidates, $index, $errors, $candidate, $deferred): void {
            if ($settled) {
                return;
            }
            $settled = true;
            if (method_exists($pending, 'cancel')) {
                $pending->cancel();
            }
            $errors[] = $candidate->kind->value . ':timeout';
            $this->tryCandidate($candidates, $index + 1, $errors)->then(
                static fn (array $result) => $deferred->resolve($result),
                static fn (Throwable $err) => $deferred->reject($err),
            );
        });

        $pending->then(
            function (ConnectionInterface $conn) use (&$settled, $timer, $candidate, $startedNs, $index, $deferred): void {
                if ($settled) {
                    $conn->close();

                    return;
                }
                $settled = true;
                $this->loop->cancelTimer($timer);
                $rttMs = (hrtime(true) - $startedNs) / 1e6;

                $deferred->resolve([
                    'connection' => $conn,
                    'candidate' => $candidate,
                    'rtt_ms' => $rttMs,
                    'attempts' => $index + 1,
                ]);
            },
            function (Throwable $e) use (&$settled, $timer, $candidates, $index, $errors, $candidate, $deferred): void {
                if ($settled) {
                    return;
                }
                $settled = true;
                $this->loop->cancelTimer($timer);
                $errors[] = $candidate->kind->value . ':' . PrivacySanitizer::sanitizeString($e->getMessage());

                $this->tryCandidate($candidates, $index + 1, $errors)->then(
                    static fn (array $result) => $deferred->resolve($result),
                    static fn (Throwable $err) => $deferred->reject($err),
                );
            },
        );

        return $deferred->promise();
    }

    private function connectorFor(PathCandidate $candidate): ConnectorInterface
    {
        $base = $this->tcpConnector;
        if (!$candidate->usesOuterTls()) {
            return $base;
        }

        // Outer TLS encrypts the transport against public Wi-Fi DPI/firewalls;
        // peer authentication is enforced cryptographically by the inner Ed25519+X25519 AEAD handshake.
        $tlsContext = [
            'verify_peer' => false,
            'verify_peer_name' => false,
            'allow_self_signed' => true,
            'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,
        ];
        if ($candidate->tlsServerName !== null && $candidate->tlsServerName !== '') {
            $tlsContext['peer_name'] = $candidate->tlsServerName;
            $tlsContext['SNI_enabled'] = true;
        }

        return new SecureConnector($base, $this->loop, $tlsContext);
    }

    private function normalizeDialUri(PathCandidate $candidate): string
    {
        $uri = trim($candidate->uri);
        if ($candidate->usesOuterTls()) {
            $uri = preg_replace('#^(tcp|tls)://#i', '', $uri) ?? $uri;

            return 'tls://' . $uri;
        }

        return str_contains($uri, '://') ? $uri : 'tcp://' . $uri;
    }
}
