<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Proxy;

use InvalidArgumentException;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Transport\Mux\MuxStream;

/**
 * Loopback-only (127.0.0.1) RFC 1928 SOCKS5 proxy server (NO-AUTH, TCP CONNECT for IPv4/Domain/IPv6).
 *
 * Applications connect locally to 127.0.0.1:<port> without kernel drivers or admin privileges;
 * every CONNECT stream is tunneled through an encrypted Rigmesh peer exit node.
 */
final class Socks5ProxyServer
{
    private const string LOOPBACK = '127.0.0.1';
    private const int MAX_EARLY_BYTES = 262_144;

    private readonly LoopInterface $loop;
    /** @var callable(NetworkRouteKind, string, int): PromiseInterface<array{stream: MuxStream, trailing_bytes: string}> */
    private $openStream;
    private ?SocketServer $server = null;
    /** @var array<int, ConnectionInterface> */
    private array $clients = [];
    private int $localPort = 0;

    /**
     * @param callable(NetworkRouteKind, string, int): PromiseInterface<array{stream: MuxStream, trailing_bytes: string}> $openStream
     */
    public function __construct(
        callable $openStream,
        ?LoopInterface $loop = null,
    ) {
        $this->openStream = $openStream;
        $this->loop = $loop ?? Loop::get();
    }

    public function listen(int $localPort = 0, string $bindHost = self::LOOPBACK): string
    {
        if ($bindHost !== self::LOOPBACK) {
            throw new InvalidArgumentException('SOCKS5 proxy listeners must bind 127.0.0.1 (loopback only).');
        }
        if ($localPort < 0 || $localPort > 65535) {
            throw new InvalidArgumentException('SOCKS5 local port must be 0-65535.');
        }
        if ($this->server !== null) {
            return (string) $this->server->getAddress();
        }

        $server = new SocketServer(self::LOOPBACK . ':' . $localPort, [], $this->loop);
        $address = (string) $server->getAddress();
        $this->localPort = (int) parse_url($address, PHP_URL_PORT);
        $server->on('connection', function (ConnectionInterface $conn): void {
            $this->handleClient($conn);
        });
        $this->server = $server;

        return $address;
    }

    public function localPort(): int
    {
        return $this->localPort;
    }

    public function activeConnections(): int
    {
        return count($this->clients);
    }

    public function close(): void
    {
        if ($this->server !== null) {
            $this->server->close();
            $this->server = null;
        }
        $open = $this->clients;
        $this->clients = [];
        foreach ($open as $conn) {
            $conn->close();
        }
    }

    private function handleClient(ConnectionInterface $conn): void
    {
        $connId = spl_object_id($conn);
        $this->clients[$connId] = $conn;

        $state = 'greeting'; // greeting -> request -> opening -> streaming
        $buf = '';
        $early = '';
        $localEof = false;
        $closed = false;
        /** @var MuxStream|null $muxStream */
        $muxStream = null;

        $cleanup = function () use (&$closed, $connId, $conn, &$muxStream): void {
            if ($closed) {
                return;
            }
            $closed = true;
            unset($this->clients[$connId]);
            if ($muxStream !== null && !$muxStream->isClosed()) {
                $muxStream->close();
            }
            $muxStream = null;
            $conn->close();
        };

        $conn->on('close', $cleanup);
        $conn->on('error', $cleanup);
        $conn->on('end', static function () use (&$localEof, &$muxStream): void {
            $localEof = true;
            if ($muxStream !== null && !$muxStream->isLocalClosed()) {
                $muxStream->close();
            }
        });

        $conn->on('data', function (string $chunk) use (
            $conn,
            $connId,
            &$state,
            &$buf,
            &$early,
            &$localEof,
            &$closed,
            &$muxStream,
            $cleanup,
        ): void {
            if ($closed || $chunk === '') {
                return;
            }

            if ($state === 'streaming' && $muxStream !== null) {
                try {
                    $muxStream->write($chunk);
                } catch (Throwable) {
                    $cleanup();
                }

                return;
            }

            if ($state === 'opening') {
                if (strlen($early) + strlen($chunk) > self::MAX_EARLY_BYTES) {
                    $cleanup();

                    return;
                }
                $early .= $chunk;

                return;
            }

            $buf .= $chunk;

            if ($state === 'greeting') {
                if (strlen($buf) < 2) {
                    return;
                }
                $ver = ord($buf[0]);
                $nmethods = ord($buf[1]);
                if ($ver !== 0x05) {
                    $cleanup();

                    return;
                }
                if (strlen($buf) < 2 + $nmethods) {
                    return;
                }
                $methods = substr($buf, 2, $nmethods);
                $buf = substr($buf, 2 + $nmethods);

                if (!str_contains($methods, "\x00")) {
                    $closed = true;
                    unset($this->clients[$connId]);
                    $conn->end("\x05\xFF");

                    return;
                }
                $conn->write("\x05\x00");
                $state = 'request';
                if ($buf === '') {
                    return;
                }
            }

            if ($state === 'request') {
                $parsed = self::tryParseConnectRequest($buf);
                if ($parsed === null) {
                    return; // Need more bytes.
                }
                if (isset($parsed['error'])) {
                    $closed = true;
                    unset($this->clients[$connId]);
                    $conn->end(self::replyPacket($parsed['reply_code']));

                    return;
                }

                $host = $parsed['host'];
                $port = $parsed['port'];
                $buf = $parsed['rest'];
                if ($buf !== '') {
                    if (strlen($early) + strlen($buf) > self::MAX_EARLY_BYTES) {
                        $cleanup();

                        return;
                    }
                    $early .= $buf;
                    $buf = '';
                }
                $state = 'opening';

                ($this->openStream)(NetworkRouteKind::InternetProxy, $host, $port)->then(
                    static function (array $opened) use (
                        $conn,
                        &$state,
                        &$early,
                        &$localEof,
                        &$closed,
                        &$muxStream,
                        $cleanup,
                    ): void {
                        if ($closed) {
                            $opened['stream']->close();

                            return;
                        }
                        /** @var MuxStream $stream */
                        $stream = $opened['stream'];
                        $muxStream = $stream;
                        $state = 'streaming';

                        $stream->onData(static function (string $data) use ($conn, &$closed): void {
                            if (!$closed && $data !== '') {
                                $conn->write($data);
                            }
                        });
                        $stream->onClose(static function () use ($conn, &$closed): void {
                            if (!$closed) {
                                $conn->end();
                            }
                        });
                        $stream->onReset($cleanup);

                        // Send RFC 1928 succeeded reply with zeroed bind address (0.0.0.0:0) to avoid leaking host IPs.
                        $conn->write(self::replyPacket(0x00));

                        if (($opened['trailing_bytes'] ?? '') !== '') {
                            $conn->write($opened['trailing_bytes']);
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
                            $conn->end();
                        }
                    },
                    function (Throwable $e) use ($conn, $connId, &$closed): void {
                        if (!$closed) {
                            $closed = true;
                            unset($this->clients[$connId]);
                            $msg = strtolower($e->getMessage());
                            $code = (str_contains($msg, 'policy_denied') || str_contains($msg, 'ssrf_blocked'))
                                ? 0x02 // Connection not allowed by ruleset
                                : 0x04; // Host unreachable
                            $conn->end(self::replyPacket($code));
                        }
                    },
                );
            }
        });
    }

    /**
     * @return array{host: string, port: int, rest: string}|array{error: string, reply_code: int}|null
     */
    private static function tryParseConnectRequest(string $buf): ?array
    {
        if (strlen($buf) < 4) {
            return null;
        }
        $ver = ord($buf[0]);
        $cmd = ord($buf[1]);
        $rsv = ord($buf[2]);
        $atyp = ord($buf[3]);

        if ($ver !== 0x05 || $rsv !== 0x00) {
            return ['error' => 'unsupported version or non-zero rsv', 'reply_code' => 0x01];
        }
        if ($cmd !== 0x01) {
            return ['error' => 'only CONNECT supported', 'reply_code' => 0x07];
        }

        if ($atyp === 0x01) { // IPv4
            if (strlen($buf) < 10) {
                return null;
            }
            $host = @inet_ntop(substr($buf, 4, 4));
            if (!is_string($host)) {
                return ['error' => 'invalid ipv4', 'reply_code' => 0x08];
            }
            $port = (int) unpack('n', substr($buf, 8, 2))[1];
            if ($port < 1) {
                return ['error' => 'invalid port', 'reply_code' => 0x01];
            }

            return ['host' => $host, 'port' => $port, 'rest' => substr($buf, 10)];
        }

        if ($atyp === 0x03) { // Domain
            if (strlen($buf) < 5) {
                return null;
            }
            $len = ord($buf[4]);
            if ($len === 0) {
                return ['error' => 'empty domain', 'reply_code' => 0x01];
            }
            if (strlen($buf) < 5 + $len + 2) {
                return null;
            }
            $host = substr($buf, 5, $len);
            if (preg_match('/[\x00-\x20\x7f]/', $host) === 1) {
                return ['error' => 'invalid domain characters', 'reply_code' => 0x01];
            }
            $port = (int) unpack('n', substr($buf, 5 + $len, 2))[1];
            if ($port < 1) {
                return ['error' => 'invalid port', 'reply_code' => 0x01];
            }

            return ['host' => $host, 'port' => $port, 'rest' => substr($buf, 7 + $len)];
        }

        if ($atyp === 0x04) { // IPv6
            if (strlen($buf) < 22) {
                return null;
            }
            $host = @inet_ntop(substr($buf, 4, 16));
            if (!is_string($host)) {
                return ['error' => 'invalid ipv6', 'reply_code' => 0x08];
            }
            $port = (int) unpack('n', substr($buf, 20, 2))[1];
            if ($port < 1) {
                return ['error' => 'invalid port', 'reply_code' => 0x01];
            }

            return ['host' => $host, 'port' => $port, 'rest' => substr($buf, 22)];
        }

        return ['error' => 'unsupported address type', 'reply_code' => 0x08];
    }

    private static function replyPacket(int $repCode): string
    {
        return "\x05" . chr($repCode) . "\x00\x01\x00\x00\x00\x00\x00\x00";
    }
}
