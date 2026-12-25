<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Dns;

use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Network\Acl\IpRangeMatcher;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Cross-OS system DNS resolver using PHP's dns_get_record / gethostbynamel.
 * Resolves literal IPs immediately without touching the network.
 */
final class SystemDnsResolver implements DnsResolverInterface
{
    public function resolve(string $host): PromiseInterface
    {
        $norm = IpRangeMatcher::normalizeIp($host);
        if ($norm !== null) {
            return resolve([$norm]);
        }

        $clean = trim($host);
        if ($clean === '' || strlen($clean) > 253 || str_contains($clean, "\0")) {
            return reject(new RuntimeException('Invalid hostname.'));
        }

        $ips = [];
        $v4 = @gethostbynamel($clean);
        if (is_array($v4)) {
            foreach ($v4 as $ip) {
                $canonical = IpRangeMatcher::normalizeIp((string) $ip);
                if ($canonical !== null && !in_array($canonical, $ips, true)) {
                    $ips[] = $canonical;
                }
            }
        }

        if (function_exists('dns_get_record')) {
            $aaaa = @dns_get_record($clean, DNS_AAAA);
            if (is_array($aaaa)) {
                foreach ($aaaa as $rec) {
                    if (isset($rec['ipv6'])) {
                        $canonical = IpRangeMatcher::normalizeIp((string) $rec['ipv6']);
                        if ($canonical !== null && !in_array($canonical, $ips, true)) {
                            $ips[] = $canonical;
                        }
                    }
                }
            }
        }

        if ($ips === []) {
            return reject(new RuntimeException('DNS lookup returned no addresses.'));
        }

        return resolve($ips);
    }
}
