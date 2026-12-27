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
use Valgorithms\Rigmesh\Network\Acl\IpRangeMatcher;
use Valgorithms\Rigmesh\Network\Bluetooth\BluetoothEndpoint;
use Valgorithms\Rigmesh\Network\Dns\DnsResolverInterface;
use Valgorithms\Rigmesh\Network\Dns\ReactAsyncDnsResolver;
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
    private readonly DnsResolverInterface $dnsResolver;
    private readonly bool $customConnectorProvided;
    /** @var (callable(BluetoothEndpoint): PromiseInterface<ConnectionInterface>)|null */
    private $bluetoothDialer;

    /**
     * @param (callable(BluetoothEndpoint): PromiseInterface<ConnectionInterface>)|null $bluetoothDialer
     */
    public function __construct(
        ?LoopInterface $loop = null,
        ?ConnectorInterface $tcpConnector = null,
        ?DnsResolverInterface $dnsResolver = null,
        ?callable $bluetoothDialer = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->customConnectorProvided = $tcpConnector !== null;
        // Disable internal Connector timeout so PathCandidate::$timeoutSeconds is authoritative (even > 5s).
        $this->tcpConnector = $tcpConnector ?? new Connector(['dns' => false, 'timeout' => false], $this->loop);
        $this->dnsResolver = $dnsResolver ?? new ReactAsyncDnsResolver($this->loop);
        $this->bluetoothDialer = $bluetoothDialer;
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
        $dialUri = $this->normalizeDialUri($candidate);
        $dialPromise = $this->dialCandidate($candidate, $dialUri);

        /** @var Deferred<array{connection: ConnectionInterface, candidate: PathCandidate, rtt_ms: float, attempts: int}> $deferred */
        $deferred = new Deferred();
        $settled = false;

        $timer = $this->loop->addTimer($candidate->timeoutSeconds, function () use (&$settled, $dialPromise, $candidates, $index, $errors, $candidate, $deferred): void {
            if ($settled) {
                return;
            }
            $settled = true;
            if (method_exists($dialPromise, 'cancel')) {
                $dialPromise->cancel();
            }
            $errors[] = $candidate->kind->value . ':timeout';
            $this->tryCandidate($candidates, $index + 1, $errors)->then(
                static fn (array $result) => $deferred->resolve($result),
                static fn (Throwable $err) => $deferred->reject($err),
            );
        });

        $dialPromise->then(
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

    /**
     * @return PromiseInterface<ConnectionInterface>
     */
    private function dialCandidate(PathCandidate $candidate, string $dialUri): PromiseInterface
    {
        if ($candidate->isBluetoothRfcomm()) {
            try {
                $endpoint = BluetoothEndpoint::parse($candidate->uri);
            } catch (Throwable $e) {
                return reject(new RuntimeException(PrivacySanitizer::sanitizeString($e->getMessage())));
            }
            if ($this->bluetoothDialer === null) {
                return reject(new RuntimeException('Bluetooth RFCOMM dialer is not configured.'));
            }

            return ($this->bluetoothDialer)($endpoint);
        }

        $parts = parse_url($dialUri);
        $host = is_array($parts) ? (string) ($parts['host'] ?? '') : '';
        $port = is_array($parts) ? (int) ($parts['port'] ?? 0) : 0;

        // If using the default IP-literal connector and the candidate specifies a hostname (e.g. a relay domain),
        // resolve it asynchronously without Windows wmic and preserve the original hostname for TLS SNI.
        if (!$this->customConnectorProvided && $host !== '' && $port > 0 && IpRangeMatcher::normalizeIp($host) === null) {
            $sni = $candidate->tlsServerName ?? $host;
            $connector = $this->connectorFor($candidate, $sni);

            return $this->dnsResolver->resolve($host)->then(
                static function (array $ips) use ($connector, $candidate, $port): PromiseInterface {
                    if ($ips === []) {
                        return reject(new RuntimeException('Candidate DNS lookup returned no addresses.'));
                    }
                    $ip = $ips[0];
                    $scheme = $candidate->usesOuterTls() ? 'tls://' : 'tcp://';
                    $resolvedUri = str_contains($ip, ':') ? "{$scheme}[{$ip}]:{$port}" : "{$scheme}{$ip}:{$port}";

                    return $connector->connect($resolvedUri);
                },
            );
        }

        return $this->connectorFor($candidate)->connect($dialUri);
    }

    private function connectorFor(PathCandidate $candidate, ?string $sniOverride = null): ConnectorInterface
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
        $sni = $sniOverride ?? $candidate->tlsServerName;
        if ($sni !== null && $sni !== '') {
            $tlsContext['peer_name'] = $sni;
            $tlsContext['SNI_enabled'] = true;
        }

        return new SecureConnector($base, $this->loop, $tlsContext);
    }

    private function normalizeDialUri(PathCandidate $candidate): string
    {
        $uri = trim($candidate->uri);
        if ($candidate->isBluetoothRfcomm()) {
            return $uri;
        }
        if ($candidate->isBluetoothPan()) {
            $uri = preg_replace('#^bt\+pan://#i', '', $uri) ?? $uri;
        }
        if ($candidate->usesOuterTls()) {
            $uri = preg_replace('#^(tcp|tls)://#i', '', $uri) ?? $uri;

            return 'tls://' . $uri;
        }

        return str_contains($uri, '://') ? $uri : 'tcp://' . $uri;
    }
}
