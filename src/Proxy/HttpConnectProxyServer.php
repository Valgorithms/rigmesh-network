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
 * Loopback-only (127.0.0.1) HTTP CONNECT proxy server for browsers, git, curl, Composer, and Python.
 *
 * Bridges standard HTTP_PROXY / HTTPS_PROXY CONNECT tunnels into encrypted Rigmesh multiplexed streams.
 */
final class HttpConnectProxyServer
{
    private const string LOOPBACK = '127.0.0.1';
    private const int MAX_HEADER_BYTES = 16_384;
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
            throw new InvalidArgumentException('HTTP CONNECT proxy listeners must bind 127.0.0.1 (loopback only).');
        }
        if ($localPort < 0 || $localPort > 65535) {
            throw new InvalidArgumentException('HTTP CONNECT local port must be 0-65535.');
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

        $state = 'headers'; // headers -> opening -> streaming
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
            $headerEnd = strpos($buf, "\r\n\r\n");
            if ($headerEnd === false) {
                if (strlen($buf) > self::MAX_HEADER_BYTES) {
                    $closed = true;
                    unset($this->clients[$connId]);
                    $conn->end("HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n");
                }

                return;
            }
            if ($headerEnd > self::MAX_HEADER_BYTES) {
                $closed = true;
                unset($this->clients[$connId]);
                $conn->end("HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n");

                return;
            }

            $headerBlock = substr($buf, 0, $headerEnd);
            $early = substr($buf, $headerEnd + 4);
            $buf = '';
            if (strlen($early) > self::MAX_EARLY_BYTES) {
                $cleanup();

                return;
            }

            $parsed = self::parseConnectHeader($headerBlock);
            if ($parsed === null) {
                $closed = true;
                unset($this->clients[$connId]);
                $conn->end("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n");

                return;
            }

            $state = 'opening';
            ($this->openStream)(NetworkRouteKind::InternetProxy, $parsed['host'], $parsed['port'])->then(
                static function (array $opened) use ($conn, &$state, &$early, &$localEof, &$closed, &$muxStream, $cleanup): void {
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

                    $conn->write("HTTP/1.1 200 Connection Established\r\n\r\n");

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
                        $status = (str_contains($msg, 'policy_denied') || str_contains($msg, 'ssrf_blocked'))
                            ? '403 Forbidden'
                            : '502 Bad Gateway';
                        $conn->end("HTTP/1.1 {$status}\r\nConnection: close\r\n\r\n");
                    }
                },
            );
        });
    }

    /**
     * @return array{host: string, port: int}|null
     */
    private static function parseConnectHeader(string $headerBlock): ?array
    {
        $lines = preg_split("/\r\n/", $headerBlock);
        if (!is_array($lines) || !isset($lines[0])) {
            return null;
        }
        $parts = explode(' ', $lines[0]);
        if (count($parts) !== 3 || $parts[0] !== 'CONNECT') {
            return null;
        }
        if ($parts[2] !== 'HTTP/1.1' && $parts[2] !== 'HTTP/1.0') {
            return null;
        }

        $authority = trim($parts[1]);
        if ($authority === '' || preg_match('/[\x00-\x20\x7f]/', $authority) === 1) {
            return null;
        }
        if (str_starts_with($authority, '[')) {
            $close = strpos($authority, ']:');
            if ($close === false) {
                return null;
            }
            $host = substr($authority, 1, $close - 1);
            $portStr = substr($authority, $close + 2);
        } else {
            $colon = strrpos($authority, ':');
            if ($colon === false || strpos($authority, ':') !== $colon) {
                return null;
            }
            $host = substr($authority, 0, $colon);
            $portStr = substr($authority, $colon + 1);
        }

        if ($host === '' || !ctype_digit($portStr)) {
            return null;
        }
        $port = (int) $portStr;
        if ($port < 1 || $port > 65535) {
            return null;
        }

        return ['host' => $host, 'port' => $port];
    }
}
