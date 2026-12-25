<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Vpn;

use RuntimeException;

/**
 * Deterministic in-memory TunAdapterInterface for 100% offline L3 VPN verification.
 */
final class InMemoryTunAdapter implements TunAdapterInterface
{
    private bool $open = false;
    private string $interfaceName = '';
    private int $mtu = VpnPacketCodec::DEFAULT_MTU;

    /** @var list<callable(string): void> */
    private array $listeners = [];

    /** @var list<string> */
    private array $writtenPackets = [];

    public function open(string $interfaceName, int $mtu = VpnPacketCodec::DEFAULT_MTU): void
    {
        VpnPacketCodec::assertValidMtu($mtu);
        $this->interfaceName = $interfaceName;
        $this->mtu = $mtu;
        $this->open = true;
    }

    public function onPacket(callable $onPacket): void
    {
        $this->listeners[] = $onPacket;
    }

    public function writePacket(string $rawIpPacket): void
    {
        if (!$this->open) {
            throw new RuntimeException('InMemoryTunAdapter is not open.');
        }
        $this->writtenPackets[] = $rawIpPacket;
    }

    public function injectOutboundPacket(string $rawIpPacket): void
    {
        if (!$this->open) {
            throw new RuntimeException('InMemoryTunAdapter is not open.');
        }
        foreach ($this->listeners as $listener) {
            $listener($rawIpPacket);
        }
    }

    /**
     * @return list<string>
     */
    public function drainWrittenPackets(): array
    {
        $out = $this->writtenPackets;
        $this->writtenPackets = [];

        return $out;
    }

    public function interfaceName(): string
    {
        return $this->interfaceName;
    }

    public function isOpen(): bool
    {
        return $this->open;
    }

    public function mtu(): int
    {
        return $this->mtu;
    }

    public function close(): void
    {
        $this->open = false;
        $this->listeners = [];
    }
}
