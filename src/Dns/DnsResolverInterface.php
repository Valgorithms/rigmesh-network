<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Dns;

use React\Promise\PromiseInterface;

/**
 * Pluggable hostname resolver returning canonical IPv4/IPv6 addresses for target authorization.
 */
interface DnsResolverInterface
{
    /**
     * @return PromiseInterface<list<string>>
     */
    public function resolve(string $host): PromiseInterface;
}
