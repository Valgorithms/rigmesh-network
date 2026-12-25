<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Vpn;

use InvalidArgumentException;
use Valgorithms\Rigmesh\Network\Acl\IpRangeMatcher;

/**
 * Pure route-loop prevention and DNS-leak-protection planner for L3 TUN VPN clients.
 */
final class RouteGuard
{
    /**
     * @param list<string> $peerEndpointIps Public or LAN IPs of Rigmesh peer/relay endpoints to exclude from TUN
     * @param list<string> $dnsServers DNS server IP literals assigned inside the tunnel
     * @param list<string> $includeCidrs Explicit split-tunnel CIDRs when $fullTunnel is false
     * @return array{
     *   interface_cidr: string,
     *   mtu: int,
     *   full_tunnel: bool,
     *   included_routes: list<string>,
     *   excluded_host_routes: list<string>,
     *   dns_servers: list<string>,
     *   dns_leak_protection: bool
     * }
     */
    public static function buildPlan(
        string $interfaceCidr,
        array $peerEndpointIps,
        array $dnsServers,
        int $mtu = VpnPacketCodec::DEFAULT_MTU,
        bool $fullTunnel = true,
        array $includeCidrs = [],
    ): array {
        VpnPacketCodec::assertValidMtu($mtu);
        self::assertValidCidr($interfaceCidr);

        $excluded = [];
        foreach ($peerEndpointIps as $rawIp) {
            $norm = IpRangeMatcher::normalizeIp($rawIp);
            if ($norm === null) {
                throw new InvalidArgumentException("Invalid peer endpoint IP: {$rawIp}");
            }
            $prefix = str_contains($norm, ':') ? '/128' : '/32';
            $entry = $norm . $prefix;
            if (!in_array($entry, $excluded, true)) {
                $excluded[] = $entry;
            }
        }

        $cleanDns = [];
        foreach ($dnsServers as $rawDns) {
            $norm = IpRangeMatcher::normalizeIp($rawDns);
            if ($norm === null) {
                throw new InvalidArgumentException("Invalid DNS server IP: {$rawDns}");
            }
            if (!in_array($norm, $cleanDns, true)) {
                $cleanDns[] = $norm;
            }
        }

        if ($fullTunnel) {
            $included = ['0.0.0.0/0', '::/0'];
        } else {
            if ($includeCidrs === []) {
                throw new InvalidArgumentException('Split-tunnel mode requires at least one CIDR in includeCidrs.');
            }
            $included = [];
            foreach ($includeCidrs as $cidr) {
                self::assertValidCidr($cidr);
                if (!in_array($cidr, $included, true)) {
                    $included[] = $cidr;
                }
            }
        }

        return [
            'interface_cidr' => $interfaceCidr,
            'mtu' => $mtu,
            'full_tunnel' => $fullTunnel,
            'included_routes' => $included,
            'excluded_host_routes' => $excluded,
            'dns_servers' => $cleanDns,
            'dns_leak_protection' => $fullTunnel || $cleanDns !== [],
        ];
    }

    private static function assertValidCidr(string $cidr): void
    {
        if (!str_contains($cidr, '/')) {
            throw new InvalidArgumentException("CIDR must contain '/': {$cidr}");
        }
        // Validate syntax via IpRangeMatcher::matchesCidr without throwing false errors on valid IPv6.
        [$net] = explode('/', $cidr, 2);
        $probe = str_contains($net, ':') ? '::' : '0.0.0.0';
        IpRangeMatcher::matchesCidr($probe, $cidr);
    }
}
