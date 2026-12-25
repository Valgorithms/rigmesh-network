<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Vpn;

use InvalidArgumentException;
use RuntimeException;

/**
 * Length-prefixed binary packet framing for L3 IP packets carried over a MuxStream
 * or native TUN bridge loopback socket: [uint16 BE length || raw IP packet].
 */
final class VpnPacketCodec
{
    public const int MIN_MTU = 576;
    public const int DEFAULT_MTU = 1_420;
    public const int MAX_MTU = 9_000;
    public const int HEADER_BYTES = 2;

    public static function encode(string $rawIpPacket, int $maxMtu = self::MAX_MTU): string
    {
        self::assertValidMtu($maxMtu);
        $len = strlen($rawIpPacket);
        if ($len < 1 || $len > $maxMtu) {
            throw new InvalidArgumentException("VPN IP packet length ({$len}) must be between 1 and {$maxMtu} bytes.");
        }

        return pack('n', $len) . $rawIpPacket;
    }

    /**
     * Drain all complete length-prefixed IP packets from $buffer, leaving any trailing partial frame.
     *
     * @return list<string>
     */
    public static function drain(string &$buffer, int $maxMtu = self::MAX_MTU): array
    {
        self::assertValidMtu($maxMtu);
        $packets = [];

        while (strlen($buffer) >= self::HEADER_BYTES) {
            /** @var array{1: int} $unpacked */
            $unpacked = unpack('n', substr($buffer, 0, self::HEADER_BYTES));
            $len = $unpacked[1];

            if ($len < 1 || $len > $maxMtu) {
                $buffer = '';
                throw new RuntimeException("Invalid VPN packet length ({$len}); max MTU is {$maxMtu}.");
            }

            $frameSize = self::HEADER_BYTES + $len;
            if (strlen($buffer) < $frameSize) {
                break;
            }

            $packets[] = substr($buffer, self::HEADER_BYTES, $len);
            $buffer = substr($buffer, $frameSize);
        }

        return $packets;
    }

    public static function assertValidMtu(int $mtu): void
    {
        if ($mtu < self::MIN_MTU || $mtu > self::MAX_MTU) {
            throw new InvalidArgumentException('VPN MTU must be between ' . self::MIN_MTU . ' and ' . self::MAX_MTU . '.');
        }
    }
}
