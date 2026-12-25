<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Acl;

use InvalidArgumentException;

/**
 * Explicit allowlist rule for LAN peripheral or LAN service forwarding.
 *
 * Supported string forms:
 * - "192.168.1.50:9100"
 * - "192.168.1.0/24:80,443,631"
 * - "10.0.0.0/24:8000-8010"
 * - "[fe80::1]:9100"
 * - "[fd00::/8]:443"
 */
final readonly class LanTargetRule
{
    /**
     * @param list<array{0: int, 1: int}> $portRanges Inclusive [min, max] port ranges
     */
    public function __construct(
        public string $addressOrCidr,
        public array $portRanges,
    ) {
        if ($portRanges === []) {
            throw new InvalidArgumentException('LanTargetRule requires at least one port.');
        }
    }

    public static function parse(string $spec): self
    {
        $trimmed = trim($spec);
        if ($trimmed === '') {
            throw new InvalidArgumentException('LAN target rule cannot be empty.');
        }

        if (str_starts_with($trimmed, '[')) {
            $close = strpos($trimmed, ']:');
            if ($close === false) {
                throw new InvalidArgumentException("Invalid IPv6 LAN target rule (expected [addr]:port): {$spec}");
            }
            $addr = substr($trimmed, 1, $close - 1);
            $portPart = substr($trimmed, $close + 2);
        } else {
            $lastColon = strrpos($trimmed, ':');
            if ($lastColon === false) {
                throw new InvalidArgumentException("LAN target rule must specify :port: {$spec}");
            }
            $addr = substr($trimmed, 0, $lastColon);
            $portPart = substr($trimmed, $lastColon + 1);
        }

        // Validate address / CIDR syntax immediately.
        IpRangeMatcher::matchesCidr('127.0.0.1', $addr);

        $ranges = [];
        foreach (explode(',', $portPart) as $token) {
            $token = trim($token);
            if ($token === '') {
                continue;
            }
            if (str_contains($token, '-')) {
                [$startStr, $endStr] = explode('-', $token, 2);
                if (!ctype_digit($startStr) || !ctype_digit($endStr)) {
                    throw new InvalidArgumentException("Invalid port range '{$token}' in LAN target rule.");
                }
                $start = (int) $startStr;
                $end = (int) $endStr;
                if ($start < 1 || $end > 65535 || $start > $end) {
                    throw new InvalidArgumentException("Port range out of bounds '{$token}'.");
                }
                $ranges[] = [$start, $end];
            } else {
                if (!ctype_digit($token)) {
                    throw new InvalidArgumentException("Invalid port '{$token}' in LAN target rule.");
                }
                $port = (int) $token;
                if ($port < 1 || $port > 65535) {
                    throw new InvalidArgumentException("Port out of bounds '{$token}'.");
                }
                $ranges[] = [$port, $port];
            }
        }

        if ($ranges === []) {
            throw new InvalidArgumentException("No valid ports in LAN target rule: {$spec}");
        }

        return new self($addr, $ranges);
    }

    public function matches(string $ip, int $port): bool
    {
        if (!IpRangeMatcher::matchesCidr($ip, $this->addressOrCidr)) {
            return false;
        }
        foreach ($this->portRanges as [$min, $max]) {
            if ($port >= $min && $port <= $max) {
                return true;
            }
        }

        return false;
    }
}
