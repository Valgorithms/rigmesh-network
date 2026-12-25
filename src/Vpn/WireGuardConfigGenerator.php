<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Vpn;

use InvalidArgumentException;
use Valgorithms\Rigmesh\Network\Acl\IpRangeMatcher;

/**
 * Generates WireGuard INI configuration for operators delegating kernel-level L3 routing
 * to an existing native WireGuard installation alongside Rigmesh.
 */
final class WireGuardConfigGenerator
{
    /**
     * @param list<string> $dnsServers
     * @param list<string> $allowedIps
     */
    public static function generate(
        string $clientPrivateKeyB64,
        string $interfaceAddressCidr,
        string $peerPublicKeyB64,
        string $peerEndpoint,
        array $allowedIps = ['0.0.0.0/0', '::/0'],
        array $dnsServers = [],
        int $mtu = VpnPacketCodec::DEFAULT_MTU,
        int $persistentKeepalive = 25,
        ?string $presharedKeyB64 = null,
    ): string {
        VpnPacketCodec::assertValidMtu($mtu);
        if (trim($clientPrivateKeyB64) === '' || trim($peerPublicKeyB64) === '') {
            throw new InvalidArgumentException('WireGuard keys must not be empty.');
        }
        if ($allowedIps === []) {
            throw new InvalidArgumentException('WireGuard AllowedIPs must not be empty.');
        }
        foreach ($dnsServers as $dns) {
            if (IpRangeMatcher::normalizeIp($dns) === null) {
                throw new InvalidArgumentException("Invalid WireGuard DNS IP: {$dns}");
            }
        }

        $lines = [
            '[Interface]',
            'PrivateKey = ' . trim($clientPrivateKeyB64),
            'Address = ' . trim($interfaceAddressCidr),
            'MTU = ' . $mtu,
        ];
        if ($dnsServers !== []) {
            $lines[] = 'DNS = ' . implode(', ', array_map('trim', $dnsServers));
        }

        $lines[] = '';
        $lines[] = '[Peer]';
        $lines[] = 'PublicKey = ' . trim($peerPublicKeyB64);
        if ($presharedKeyB64 !== null && trim($presharedKeyB64) !== '') {
            $lines[] = 'PresharedKey = ' . trim($presharedKeyB64);
        }
        $lines[] = 'Endpoint = ' . trim($peerEndpoint);
        $lines[] = 'AllowedIPs = ' . implode(', ', array_map('trim', $allowedIps));
        if ($persistentKeepalive > 0) {
            $lines[] = 'PersistentKeepalive = ' . $persistentKeepalive;
        }

        return implode("\n", $lines) . "\n";
    }

    /**
     * Redact private/preshared key values before displaying or logging a WireGuard config.
     */
    public static function sanitizeForDisplay(string $ini): string
    {
        return (string) preg_replace(
            '/^(PrivateKey|PresharedKey)\s*=\s*.+$/mi',
            '$1 = [REDACTED]',
            $ini,
        );
    }
}
