<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Dns;

use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Network\Acl\IpRangeMatcher;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Deterministic in-memory DNS resolver for offline verification and pinned service aliases.
 */
final class StaticDnsResolver implements DnsResolverInterface
{
    /** @var array<string, list<string>> */
    private array $records = [];

    /**
     * @param array<string, list<string>> $records
     */
    public function __construct(array $records = [])
    {
        foreach ($records as $host => $ips) {
            $this->add($host, $ips);
        }
    }

    /**
     * @param list<string> $ips
     */
    public function add(string $host, array $ips): void
    {
        $this->records[strtolower(trim($host))] = array_values($ips);
    }

    public function resolve(string $host): PromiseInterface
    {
        $norm = IpRangeMatcher::normalizeIp($host);
        if ($norm !== null) {
            return resolve([$norm]);
        }

        $key = strtolower(trim($host));
        if (!isset($this->records[$key]) || $this->records[$key] === []) {
            return reject(new RuntimeException("DNS resolution failed for host."));
        }

        return resolve($this->records[$key]);
    }
}
