<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Vpn;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use RuntimeException;

/**
 * Cross-OS ReactPHP TunAdapterInterface bridging the native C11 `rigmesh_tun_bridge` binary
 * over an authenticated loopback TCP socket (avoiding non-blocking anonymous pipes on Windows).
 */
final class NativeTunBridgeAdapter implements TunAdapterInterface
{
    private const string HELLO_PREFIX = 'RIGMESH-TUN-V1 ';

    private readonly LoopInterface $loop;
    private int $mtu = VpnPacketCodec::DEFAULT_MTU;
    private ?SocketServer $controlServer = null;
    private ?ConnectionInterface $bridgeConn = null;
    /** @var resource|null */
    private $process = null;
    private bool $authenticated = false;
    private string $recvBuffer = '';

    /** @var list<callable(string): void> */
    private array $listeners = [];

    public function __construct(
        private readonly string $binaryPath,
        ?LoopInterface $loop = null,
    ) {
        $this->loop = $loop ?? Loop::get();
    }

    public function open(string $interfaceName, int $mtu = VpnPacketCodec::DEFAULT_MTU): void
    {
        VpnPacketCodec::assertValidMtu($mtu);
        if ($this->process !== null) {
            return;
        }
        if ($this->binaryPath === '' || !is_file($this->binaryPath)) {
            throw new RuntimeException('Native TUN bridge binary not found.');
        }

        $this->mtu = $mtu;
        $token = bin2hex(random_bytes(32));
        $server = new SocketServer('127.0.0.1:0', [], $this->loop);
        $port = (int) parse_url((string) $server->getAddress(), PHP_URL_PORT);
        $this->controlServer = $server;

        $server->on('connection', function (ConnectionInterface $conn) use ($token): void {
            if ($this->bridgeConn !== null) {
                $conn->close();

                return;
            }
            $this->bridgeConn = $conn;
            $this->authenticated = false;
            $this->recvBuffer = '';

            $conn->on('data', function (string $chunk) use ($conn, $token): void {
                $this->recvBuffer .= $chunk;
                if (!$this->authenticated) {
                    $nl = strpos($this->recvBuffer, "\n");
                    if ($nl === false) {
                        if (strlen($this->recvBuffer) > 256) {
                            $conn->close();
                        }

                        return;
                    }
                    $line = trim(substr($this->recvBuffer, 0, $nl));
                    $this->recvBuffer = substr($this->recvBuffer, $nl + 1);
                    if (!hash_equals(self::HELLO_PREFIX . $token, $line)) {
                        $conn->close();

                        return;
                    }
                    $this->authenticated = true;
                }

                try {
                    $packets = VpnPacketCodec::drain($this->recvBuffer, $this->mtu);
                } catch (RuntimeException) {
                    $conn->close();

                    return;
                }

                foreach ($packets as $pkt) {
                    foreach ($this->listeners as $listener) {
                        $listener($pkt);
                    }
                }
            });

            $conn->on('close', function (): void {
                $this->bridgeConn = null;
                $this->authenticated = false;
            });
        });

        $cmd = [
            $this->binaryPath,
            '--iface',
            $interfaceName,
            '--mtu',
            (string) $mtu,
            '--connect',
            '127.0.0.1:' . $port,
            '--token',
            $token,
        ];

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $pipes = [];
        $proc = @proc_open($cmd, $descriptors, $pipes, null, null, ['bypass_shell' => true]);
        if (!is_resource($proc)) {
            $this->close();
            throw new RuntimeException('Failed to spawn native TUN bridge process.');
        }
        foreach ($pipes as $pipe) {
            if (is_resource($pipe)) {
                @fclose($pipe);
            }
        }
        $this->process = $proc;
    }

    public function onPacket(callable $onPacket): void
    {
        $this->listeners[] = $onPacket;
    }

    public function isConnected(): bool
    {
        return $this->bridgeConn !== null && $this->authenticated;
    }

    public function writePacket(string $rawIpPacket): void
    {
        if ($this->bridgeConn === null || !$this->authenticated) {
            throw new RuntimeException('Native TUN bridge is not connected.');
        }
        $this->bridgeConn->write(VpnPacketCodec::encode($rawIpPacket, $this->mtu));
    }

    public function mtu(): int
    {
        return $this->mtu;
    }

    public function close(): void
    {
        $this->authenticated = false;
        $this->recvBuffer = '';
        $this->listeners = [];

        if ($this->bridgeConn !== null) {
            $this->bridgeConn->close();
            $this->bridgeConn = null;
        }
        if ($this->controlServer !== null) {
            $this->controlServer->close();
            $this->controlServer = null;
        }
        if (is_resource($this->process)) {
            @proc_terminate($this->process);
            @proc_close($this->process);
            $this->process = null;
        }
    }
}
