<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Bluetooth;

use InvalidArgumentException;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Transport\BluetoothTransport;

use function React\Promise\reject;

/**
 * Cross-OS ReactPHP bridge for the native C11 `rigmesh_bt_bridge` binary.
 *
 * Bridges Bluetooth RFCOMM SPP streams to loopback TCP (`127.0.0.1`) so ReactPHP stays
 * non-blocking on both Windows (Win32 Winsock `AF_BTH` + SDP registration) and Linux (BlueZ).
 */
final class NativeBluetoothBridge
{
    private const string CLIENT_HELLO_PREFIX = 'RIGMESH-BT-V1 ';

    private readonly LoopInterface $loop;

    /** @var resource|null */
    private $serverProcess = null;
    private ?string $serverUuid = null;
    private ?int $serverChannel = null;

    /** @var array<int, resource> */
    private array $clientProcesses = [];

    public function __construct(
        private readonly string $binaryPath,
        ?LoopInterface $loop = null,
    ) {
        $this->loop = $loop ?? Loop::get();
    }

    public function binaryPath(): string
    {
        return $this->binaryPath;
    }

    public function isServerRunning(): bool
    {
        if (!is_resource($this->serverProcess)) {
            return false;
        }
        $status = @proc_get_status($this->serverProcess);

        return is_array($status) && ($status['running'] ?? false) === true;
    }

    public function serverUuid(): ?string
    {
        return $this->serverUuid;
    }

    public function serverChannel(): ?int
    {
        return $this->serverChannel;
    }

    /**
     * Launch `rigmesh_bt_bridge --listen` forwarding incoming RFCOMM connections to a local
     * loopback TCP server (`127.0.0.1:<port>`).
     */
    public function startServerBridge(
        string $forwardLoopbackUri,
        string $uuid = BluetoothTransport::RIGMESH_SPP_UUID,
        ?int $channel = null,
        string $serviceName = 'Rigmesh Network RFCOMM',
    ): void {
        if ($this->serverProcess !== null) {
            return;
        }
        $this->assertBinaryExists();
        $forwardHostPort = self::parseLoopbackHostPort($forwardLoopbackUri);
        $cleanUuid = strtolower(trim($uuid));
        if (!BluetoothTransport::isValidUuid($cleanUuid)) {
            throw new InvalidArgumentException('Invalid Bluetooth RFCOMM service UUID.');
        }
        if ($channel !== null && !BluetoothTransport::isValidRfcommChannel($channel)) {
            throw new InvalidArgumentException('Bluetooth RFCOMM channel must be between 1 and 30.');
        }

        $cmd = [
            $this->binaryPath,
            '--listen',
            '--forward',
            $forwardHostPort,
            '--uuid',
            $cleanUuid,
            '--name',
            trim($serviceName) !== '' ? trim($serviceName) : 'Rigmesh Network RFCOMM',
        ];
        if ($channel !== null) {
            $cmd[] = '--channel';
            $cmd[] = (string) $channel;
        }

        $pipes = [];
        $proc = @proc_open(
            $cmd,
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            null,
            null,
            ['bypass_shell' => true],
        );
        if (!is_resource($proc)) {
            throw new RuntimeException('Failed to spawn native Bluetooth RFCOMM server bridge.');
        }
        foreach ($pipes as $pipe) {
            if (is_resource($pipe)) {
                @fclose($pipe);
            }
        }

        $this->serverProcess = $proc;
        $this->serverUuid = $cleanUuid;
        $this->serverChannel = $channel;
    }

    /**
     * Spawn `rigmesh_bt_bridge --connect-bt` to dial a remote Bluetooth RFCOMM peer and bridge
     * it back into an authenticated one-shot loopback TCP ConnectionInterface.
     *
     * @return PromiseInterface<ConnectionInterface>
     */
    public function dialRfcomm(BluetoothEndpoint $endpoint, float $timeoutSeconds = 8.0): PromiseInterface
    {
        if ($endpoint->kind !== NetworkPathKind::BluetoothRfcomm || $endpoint->mac === null) {
            return reject(new InvalidArgumentException('dialRfcomm() requires a BluetoothRfcomm endpoint.'));
        }
        if ($this->binaryPath === '' || !is_file($this->binaryPath)) {
            return reject(new RuntimeException('Native Bluetooth bridge binary not found.'));
        }

        $token = bin2hex(random_bytes(32));
        $server = new SocketServer('127.0.0.1:0', [], $this->loop);
        $port = (int) parse_url((string) $server->getAddress(), PHP_URL_PORT);

        $cmd = [
            $this->binaryPath,
            '--connect-bt',
            $endpoint->mac,
            '--uuid',
            $endpoint->uuid,
            '--forward',
            '127.0.0.1:' . $port,
            '--token',
            $token,
        ];
        if ($endpoint->channel !== null) {
            $cmd[] = '--channel';
            $cmd[] = (string) $endpoint->channel;
        }

        $pipes = [];
        $proc = @proc_open(
            $cmd,
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            null,
            null,
            ['bypass_shell' => true],
        );
        if (!is_resource($proc)) {
            $server->close();

            return reject(new RuntimeException('Failed to spawn native Bluetooth RFCOMM client bridge.'));
        }
        foreach ($pipes as $pipe) {
            if (is_resource($pipe)) {
                @fclose($pipe);
            }
        }

        $procId = (int) $proc;
        $this->clientProcesses[$procId] = $proc;

        $terminateProc = function () use ($procId, &$proc): void {
            if (isset($this->clientProcesses[$procId])) {
                $p = $this->clientProcesses[$procId];
                unset($this->clientProcesses[$procId]);
                if (is_resource($p)) {
                    @proc_terminate($p);
                    @proc_close($p);
                }
            }
            $proc = null;
        };

        $settled = false;
        /** @var \React\EventLoop\TimerInterface|null $timer */
        $timer = null;

        /** @var Deferred<ConnectionInterface> $deferred */
        $deferred = new Deferred(function () use (&$settled, &$timer, $server, $terminateProc): void {
            $settled = true;
            if ($timer !== null) {
                $this->loop->cancelTimer($timer);
                $timer = null;
            }
            $server->close();
            $terminateProc();
        });

        $timer = $this->loop->addTimer(max(0.25, $timeoutSeconds), static function () use (&$settled, &$timer, $server, $terminateProc, $deferred): void {
            $timer = null;
            if ($settled) {
                return;
            }
            $settled = true;
            $server->close();
            $terminateProc();
            $deferred->reject(new RuntimeException('Timed out waiting for Bluetooth RFCOMM bridge connection.'));
        });

        $server->on('connection', function (ConnectionInterface $conn) use (&$settled, $server, &$timer, $token, $terminateProc, $deferred): void {
            if ($settled) {
                $conn->close();

                return;
            }
            $buf = '';
            $authHandler = null;
            $authHandler = function (string $chunk) use ($conn, &$buf, &$settled, &$authHandler, $server, &$timer, $token, $terminateProc, $deferred): void {
                if ($settled) {
                    return;
                }
                $buf .= $chunk;
                $nl = strpos($buf, "\n");
                if ($nl === false) {
                    if (strlen($buf) > 256) {
                        $conn->close();
                    }

                    return;
                }
                $line = trim(substr($buf, 0, $nl));
                $trailing = substr($buf, $nl + 1);
                if (!hash_equals(self::CLIENT_HELLO_PREFIX . $token, $line)) {
                    $conn->close();

                    return;
                }

                $settled = true;
                if ($timer !== null) {
                    $this->loop->cancelTimer($timer);
                    $timer = null;
                }
                $server->close();
                if ($authHandler !== null) {
                    $conn->removeListener('data', $authHandler);
                }
                $conn->on('close', $terminateProc);
                $deferred->resolve($conn);
                if ($trailing !== '') {
                    $this->loop->futureTick(static function () use ($conn, $trailing): void {
                        $conn->emit('data', [$trailing]);
                    });
                }
            };
            $conn->on('data', $authHandler);
        });

        return $deferred->promise();
    }

    /**
     * Build a PathConnector-compatible RFCOMM dialer closure.
     *
     * @return callable(BluetoothEndpoint): PromiseInterface<ConnectionInterface>
     */
    public function asPathDialer(float $timeoutSeconds = 8.0): callable
    {
        return fn (BluetoothEndpoint $endpoint): PromiseInterface => $this->dialRfcomm($endpoint, $timeoutSeconds);
    }

    public function close(): void
    {
        if (is_resource($this->serverProcess)) {
            @proc_terminate($this->serverProcess);
            @proc_close($this->serverProcess);
            $this->serverProcess = null;
        }
        $this->serverUuid = null;
        $this->serverChannel = null;

        foreach ($this->clientProcesses as $id => $proc) {
            unset($this->clientProcesses[$id]);
            if (is_resource($proc)) {
                @proc_terminate($proc);
                @proc_close($proc);
            }
        }
    }

    public static function parseLoopbackHostPort(string $uri): string
    {
        $trimmed = trim($uri);
        $normalized = str_contains($trimmed, '://') ? $trimmed : 'tcp://' . $trimmed;
        $parts = parse_url($normalized);
        $host = is_array($parts) ? trim((string) ($parts['host'] ?? ''), '[]') : '';
        $port = is_array($parts) ? (int) ($parts['port'] ?? 0) : 0;
        if ($host !== '127.0.0.1' || $port < 1 || $port > 65535) {
            throw new InvalidArgumentException('Native Bluetooth bridge forward target must be loopback 127.0.0.1:<port>.');
        }

        return '127.0.0.1:' . $port;
    }

    private function assertBinaryExists(): void
    {
        if ($this->binaryPath === '' || !is_file($this->binaryPath)) {
            throw new RuntimeException('Native Bluetooth bridge binary not found.');
        }
    }
}
