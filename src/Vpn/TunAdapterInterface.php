<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Vpn;

/**
 * Phase 2 seam for optional OS-native L3 TUN / Wintun / Android VpnService drivers.
 * Phase 1 runs 100% in user-space (multiplexed port forwarding + SOCKS5/HTTP CONNECT).
 */
interface TunAdapterInterface
{
    public function open(string $interfaceName, int $mtu = 1_420): void;

    /**
     * Register a callback invoked whenever an outbound L3 IP packet is read from the OS TUN device.
     *
     * @param callable(string): void $onPacket
     */
    public function onPacket(callable $onPacket): void;

    public function writePacket(string $rawIpPacket): void;

    public function mtu(): int;

    public function close(): void;
}
