<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Acl;

use React\Promise\PromiseInterface;
use Throwable;
use Valgorithms\Rigmesh\Network\Dns\DnsResolverInterface;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustedPeer;

use function React\Promise\resolve;

/**
 * Authorizes a peer's net.open target against SharePolicy, LAN allowlists, and SSRF guards.
 *
 * Resolves DNS ONCE on the exit peer, validates EVERY returned IP address (preventing split-record
 * SSRF bypasses), and returns the exact pinned canonical IP literal so callers dial without re-resolving.
 */
final class TargetAuthorizer
{
    /** @var list<LanTargetRule> */
    private readonly array $lanRules;

    public function __construct(
        private readonly SharePolicy $policy,
        private readonly DnsResolverInterface $dns,
        private readonly bool $allowTestNonPublicOverride = false,
    ) {
        $rules = [];
        foreach ($policy->allowedLanTargets as $spec) {
            $rules[] = LanTargetRule::parse($spec);
        }
        $this->lanRules = $rules;
    }

    /**
     * @param array{
     *   active_net_streams?: int,
     *   on_battery?: bool,
     *   battery_percent?: int,
     *   on_metered_network?: bool,
     *   network_scope?: NetworkScope,
     *   now_unix?: int
     * } $runtimeContext
     * @return PromiseInterface<array{allowed: bool, code: string, reason: string, dial_ip: ?string, dial_port: int}>
     */
    public function authorize(
        TrustedPeer $peer,
        NetworkRouteKind $kind,
        string $host,
        int $port,
        array $runtimeContext = [],
    ): PromiseInterface {
        if ($port < 1 || $port > 65535) {
            return resolve([
                'allowed' => false,
                'code' => 'policy_denied',
                'reason' => 'Invalid target port.',
                'dial_ip' => null,
                'dial_port' => 0,
            ]);
        }

        if ($kind === NetworkRouteKind::Loopback) {
            $decision = $this->policy->authorize($peer, CapabilityScope::NetTunnelLoopback, [
                ...$runtimeContext,
                'target_port' => $port,
            ]);

            return resolve([
                'allowed' => $decision->allowed,
                'code' => $decision->allowed ? 'ok' : 'policy_denied',
                'reason' => $decision->reason,
                'dial_ip' => $decision->allowed ? '127.0.0.1' : null,
                'dial_port' => $port,
            ]);
        }

        if ($kind === NetworkRouteKind::VpnExit) {
            $decision = $this->policy->authorize($peer, CapabilityScope::NetVpnExit, $runtimeContext);

            return resolve([
                'allowed' => $decision->allowed,
                'code' => $decision->allowed ? 'ok' : 'policy_denied',
                'reason' => $decision->reason,
                'dial_ip' => null,
                'dial_port' => 0,
            ]);
        }

        if ($host === '') {
            return resolve([
                'allowed' => false,
                'code' => 'policy_denied',
                'reason' => 'Target host is required.',
                'dial_ip' => null,
                'dial_port' => 0,
            ]);
        }

        return $this->dns->resolve($host)->then(
            function (array $resolvedIps) use ($peer, $kind, $port, $runtimeContext): array {
                $canonicalIps = [];
                foreach ($resolvedIps as $rawIp) {
                    $norm = IpRangeMatcher::normalizeIp((string) $rawIp);
                    if ($norm === null) {
                        return [
                            'allowed' => false,
                            'code' => 'dns_failed',
                            'reason' => 'Resolver returned an invalid IP address.',
                            'dial_ip' => null,
                            'dial_port' => 0,
                        ];
                    }
                    $canonicalIps[] = $norm;
                }

                if ($canonicalIps === []) {
                    return [
                        'allowed' => false,
                        'code' => 'dns_failed',
                        'reason' => 'DNS resolution returned no addresses.',
                        'dial_ip' => null,
                        'dial_port' => 0,
                    ];
                }

                if ($kind === NetworkRouteKind::LanForward) {
                    // Every resolved IP must match at least one explicit LAN allowlist rule.
                    $allMatched = true;
                    foreach ($canonicalIps as $ip) {
                        $matched = false;
                        foreach ($this->lanRules as $rule) {
                            if ($rule->matches($ip, $port)) {
                                $matched = true;
                                break;
                            }
                        }
                        if (!$matched) {
                            $allMatched = false;
                            break;
                        }
                    }

                    $decision = $this->policy->authorize($peer, CapabilityScope::NetLanForward, [
                        ...$runtimeContext,
                        'target_port' => $port,
                        'lan_target_matched' => $allMatched,
                    ]);

                    return [
                        'allowed' => $decision->allowed,
                        'code' => $decision->allowed ? 'ok' : 'policy_denied',
                        'reason' => $decision->reason,
                        'dial_ip' => $decision->allowed ? $canonicalIps[0] : null,
                        'dial_port' => $port,
                    ];
                }

                // NetworkRouteKind::InternetProxy — reject if ANY resolved IP is non-public (SSRF defense).
                $anyNonPublic = false;
                if (!$this->allowTestNonPublicOverride) {
                    foreach ($canonicalIps as $ip) {
                        if (IpRangeMatcher::isNonPublic($ip)) {
                            $anyNonPublic = true;
                            break;
                        }
                    }
                }

                $decision = $this->policy->authorize($peer, CapabilityScope::NetInternetProxy, [
                    ...$runtimeContext,
                    'target_port' => $port,
                    'target_is_non_public' => $anyNonPublic,
                ]);

                return [
                    'allowed' => $decision->allowed,
                    'code' => $decision->allowed ? 'ok' : ($anyNonPublic ? 'ssrf_blocked' : 'policy_denied'),
                    'reason' => $decision->reason,
                    'dial_ip' => $decision->allowed ? $canonicalIps[0] : null,
                    'dial_port' => $port,
                ];
            },
            static function (Throwable $_): array {
                return [
                    'allowed' => false,
                    'code' => 'dns_failed',
                    'reason' => 'Target DNS resolution failed.',
                    'dial_ip' => null,
                    'dial_port' => 0,
                ];
            },
        );
    }
}
