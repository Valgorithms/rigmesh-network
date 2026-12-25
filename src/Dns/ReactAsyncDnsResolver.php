<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Dns;

use React\Dns\Config\Config;
use React\Dns\Model\Message;
use React\Dns\Resolver\Factory;
use React\Dns\Resolver\ResolverInterface;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Network\Acl\IpRangeMatcher;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Non-blocking ReactPHP async DNS resolver returning all A and AAAA records with a bounded timeout.
 *
 * Resolves IP literals synchronously without touching the network, and avoids Windows `wmic` calls
 * (forbidden on Windows event-loop paths) by reading `/etc/resolv.conf` on POSIX and falling back
 * to explicit public resolvers when system nameservers are not configured.
 */
final class ReactAsyncDnsResolver implements DnsResolverInterface
{
    /** @var list<string> */
    private const array FALLBACK_NAMESERVERS = ['1.1.1.1', '8.8.8.8'];

    private readonly LoopInterface $loop;
    private readonly float $timeoutSeconds;
    /** @var list<string>|null */
    private readonly ?array $nameservers;
    private ?ResolverInterface $resolver;

    /**
     * @param list<string>|null $nameservers
     */
    public function __construct(
        ?LoopInterface $loop = null,
        ?ResolverInterface $resolver = null,
        ?array $nameservers = null,
        float $timeoutSeconds = 3.0,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->resolver = $resolver;
        $this->nameservers = $nameservers;
        $this->timeoutSeconds = max(0.05, $timeoutSeconds);
    }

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

        $resolver = $this->resolverInstance();
        /** @var Deferred<list<string>> $deferred */
        $deferred = new Deferred();
        $settled = false;
        $pendingCount = 2;
        /** @var list<string> $ips */
        $ips = [];

        $aPromise = $resolver->resolveAll($clean, Message::TYPE_A);
        $aaaaPromise = $resolver->resolveAll($clean, Message::TYPE_AAAA);

        $timer = $this->loop->addTimer($this->timeoutSeconds, static function () use (
            &$settled,
            &$ips,
            $aPromise,
            $aaaaPromise,
            $deferred,
        ): void {
            if ($settled) {
                return;
            }
            $settled = true;
            if (method_exists($aPromise, 'cancel')) {
                $aPromise->cancel();
            }
            if (method_exists($aaaaPromise, 'cancel')) {
                $aaaaPromise->cancel();
            }
            if ($ips !== []) {
                $deferred->resolve($ips);

                return;
            }
            $deferred->reject(new RuntimeException('DNS lookup timed out.'));
        });

        $finishOne = function () use (&$settled, &$pendingCount, &$ips, $timer, $deferred): void {
            $pendingCount--;
            if ($pendingCount > 0 || $settled) {
                return;
            }
            $settled = true;
            $this->loop->cancelTimer($timer);
            if ($ips === []) {
                $deferred->reject(new RuntimeException('DNS lookup returned no addresses.'));

                return;
            }
            $deferred->resolve($ips);
        };

        $collect = static function (array $records) use (&$ips, $finishOne): void {
            foreach ($records as $record) {
                $canonical = IpRangeMatcher::normalizeIp((string) $record);
                if ($canonical !== null && !in_array($canonical, $ips, true)) {
                    $ips[] = $canonical;
                }
            }
            $finishOne();
        };
        $onErr = static function (Throwable $_) use ($finishOne): void {
            $finishOne();
        };

        $aPromise->then($collect, $onErr);
        $aaaaPromise->then($collect, $onErr);

        return $deferred->promise();
    }

    private function resolverInstance(): ResolverInterface
    {
        if ($this->resolver !== null) {
            return $this->resolver;
        }

        $config = new Config();
        if ($this->nameservers !== null && $this->nameservers !== []) {
            $config->nameservers = array_values($this->nameservers);
        } else {
            if (DIRECTORY_SEPARATOR !== '\\') {
                try {
                    $loaded = Config::loadResolvConfBlocking();
                    if ($loaded->nameservers !== []) {
                        $config->nameservers = $loaded->nameservers;
                    }
                } catch (Throwable) {
                    // Fall through to explicit defaults.
                }
            }
            if ($config->nameservers === []) {
                $config->nameservers = self::FALLBACK_NAMESERVERS;
            }
        }

        $this->resolver = (new Factory())->createCached($config, $this->loop);

        return $this->resolver;
    }
}
