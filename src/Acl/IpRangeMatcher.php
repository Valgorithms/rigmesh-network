<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Acl;

use InvalidArgumentException;

/**
 * Pure-PHP IPv4/IPv6 CIDR matcher and SSRF non-public address classifier.
 *
 * Explicitly unwraps IPv4-mapped IPv6 addresses (::ffff:0:0/96) and rejects NAT64 (64:ff9b::/96),
 * loopback, RFC 1918, CGNAT (100.64.0.0/10), link-local/cloud metadata (169.254.0.0/16, fe80::/10),
 * IPv6 ULA (fc00::/7), multicast, and reserved ranges when classifying public egress destinations.
 */
final class IpRangeMatcher
{
    /** @var list<string> */
    private const array NON_PUBLIC_IPV4_CIDRS = [
        '0.0.0.0/8',        // Current network / unspecified
        '10.0.0.0/8',       // RFC 1918 private
        '100.64.0.0/10',    // RFC 6598 CGNAT
        '127.0.0.0/8',      // Loopback
        '169.254.0.0/16',   // Link-local & cloud metadata (169.254.169.254)
        '172.16.0.0/12',    // RFC 1918 private
        '192.0.0.0/24',     // IETF protocol assignments
        '192.0.2.0/24',     // TEST-NET-1
        '192.88.99.0/24',   // RFC 7526 6to4 relay anycast
        '192.168.0.0/16',   // RFC 1918 private
        '198.18.0.0/15',    // Benchmarking
        '198.51.100.0/24',  // TEST-NET-2
        '203.0.113.0/24',   // TEST-NET-3
        '224.0.0.0/4',      // Multicast
        '240.0.0.0/4',      // Reserved / broadcast
    ];

    /** @var list<string> */
    private const array NON_PUBLIC_IPV6_CIDRS = [
        '::/128',           // Unspecified
        '::1/128',          // Loopback
        '::/96',            // Deprecated IPv4-compatible IPv6 (e.g. ::127.0.0.1)
        '::ffff:0:0:0/96',  // RFC 2765 IPv4-translated
        '64:ff9b::/96',     // NAT64 well-known prefix
        '64:ff9b:1::/48',   // NAT64 local-use
        '100::/64',         // Discard-only
        '2001::/32',        // RFC 4380 Teredo tunneling
        '2001:10::/28',     // RFC 4843 ORCHID
        '2001:20::/28',     // RFC 7343 ORCHIDv2
        '2001:db8::/32',    // Documentation
        '2002::/16',        // RFC 3056 / RFC 7526 6to4 (can embed private IPv4)
        '3fff::/20',        // RFC 9637 documentation
        'fc00::/7',         // Unique local address (ULA)
        'fe80::/10',        // Link-local
        'fec0::/10',        // Deprecated site-local
        'ff00::/8',         // Multicast
    ];

    /**
     * Normalize a raw IPv4/IPv6 string (stripping optional [brackets] and IPv6 %zone).
     * Returns null if not a valid IP literal.
     */
    public static function normalizeIp(string $raw): ?string
    {
        $trimmed = trim($raw);
        if (str_starts_with($trimmed, '[') && str_ends_with($trimmed, ']')) {
            $trimmed = substr($trimmed, 1, -1);
            if (!str_contains($trimmed, ':')) {
                return null;
            }
        }
        $zonePos = strpos($trimmed, '%');
        if ($zonePos !== false) {
            if (!str_contains($trimmed, ':')) {
                return null;
            }
            $trimmed = substr($trimmed, 0, $zonePos);
        }
        $packed = @inet_pton($trimmed);
        if ($packed === false) {
            return null;
        }

        // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d) to canonical IPv4 so IPv4 ACL/SSRF rules always apply.
        if (strlen($packed) === 16 && str_starts_with($packed, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff")) {
            $v4 = @inet_ntop(substr($packed, 12, 4));
            if (is_string($v4)) {
                return $v4;
            }
        }

        $canonical = @inet_ntop($packed);

        return is_string($canonical) ? $canonical : null;
    }

    public static function isLoopback(string $ip): bool
    {
        $norm = self::normalizeIp($ip);
        if ($norm === null) {
            return false;
        }

        return self::matchesCidr($norm, '127.0.0.0/8') || self::matchesCidr($norm, '::1/128');
    }

    public static function isLoopbackOrUnspecified(string $ip): bool
    {
        $norm = self::normalizeIp($ip);
        if ($norm === null) {
            return false;
        }

        return self::matchesCidr($norm, '127.0.0.0/8')
            || self::matchesCidr($norm, '0.0.0.0/8')
            || self::matchesCidr($norm, '::1/128')
            || self::matchesCidr($norm, '::/128');
    }

    /**
     * Returns true if the address is non-public (private, loopback, CGNAT, link-local, metadata,
     * ULA, NAT64, multicast, reserved, or unparseable).
     */
    public static function isNonPublic(string $ip): bool
    {
        $norm = self::normalizeIp($ip);
        if ($norm === null) {
            return true;
        }

        $packed = @inet_pton($norm);
        if ($packed === false) {
            return true;
        }

        if (strlen($packed) === 4) {
            foreach (self::NON_PUBLIC_IPV4_CIDRS as $cidr) {
                if (self::matchesCidr($norm, $cidr)) {
                    return true;
                }
            }

            return false;
        }

        foreach (self::NON_PUBLIC_IPV6_CIDRS as $cidr) {
            if (self::matchesCidr($norm, $cidr)) {
                return true;
            }
        }

        return false;
    }

    public static function matchesCidr(string $ip, string $cidr): bool
    {
        $normIp = self::normalizeIp($ip);
        if ($normIp === null) {
            return false;
        }

        $ipBin = @inet_pton($normIp);
        if ($ipBin === false) {
            return false;
        }

        if (!str_contains($cidr, '/')) {
            $targetNorm = self::normalizeIp($cidr);
            if ($targetNorm === null) {
                throw new InvalidArgumentException("Invalid IP literal in rule: {$cidr}");
            }

            return $normIp === $targetNorm;
        }

        [$netStr, $prefixStr] = explode('/', $cidr, 2);
        if (!ctype_digit($prefixStr)) {
            throw new InvalidArgumentException("Invalid CIDR prefix length: {$cidr}");
        }
        $prefix = (int) $prefixStr;
        $rawNet = trim($netStr);
        if (str_starts_with($rawNet, '[') && str_ends_with($rawNet, ']')) {
            $rawNet = substr($rawNet, 1, -1);
            if (!str_contains($rawNet, ':')) {
                throw new InvalidArgumentException("Invalid CIDR network address: {$cidr}");
            }
        }
        $zonePos = strpos($rawNet, '%');
        if ($zonePos !== false) {
            if (!str_contains($rawNet, ':')) {
                throw new InvalidArgumentException("Invalid CIDR network address: {$cidr}");
            }
            $rawNet = substr($rawNet, 0, $zonePos);
        }
        $netBin = @inet_pton($rawNet);
        if ($netBin === false) {
            throw new InvalidArgumentException("Invalid CIDR network address: {$cidr}");
        }

        $maxBits = strlen($netBin) * 8;
        if ($prefix < 0 || $prefix > $maxBits) {
            throw new InvalidArgumentException("CIDR prefix out of range: {$cidr}");
        }

        // Unwrap IPv4-mapped IPv6 CIDRs (::ffff:a.b.c.d/96..128) to IPv4 so they match normalized IPv4 addresses.
        if (
            strlen($netBin) === 16
            && $prefix >= 96
            && str_starts_with($netBin, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff")
        ) {
            $netBin = substr($netBin, 12, 4);
            $prefix -= 96;
        }

        if (strlen($ipBin) !== strlen($netBin)) {
            return false;
        }

        $fullBytes = intdiv($prefix, 8);
        $remBits = $prefix % 8;

        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($netBin, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($netBin[$fullBytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }
}
