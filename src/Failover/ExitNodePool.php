<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Failover;

use InvalidArgumentException;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

/**
 * Multi-exit and multi-path failover router with EWMA RTT scoring, consecutive-failure
 * circuit breakers, cooldown hysteresis (preventing flapping), and battery/metered awareness.
 */
final class ExitNodePool
{
    /**
     * @var array<string, array{
     *   peer_id: string,
     *   candidates: list<PathCandidate>,
     *   priority: int,
     *   on_battery: bool,
     *   on_metered: bool,
     *   ewma_rtt_ms: ?float,
     *   consecutive_failures: int,
     *   circuit_open_until: float,
     *   last_selected_path: ?NetworkPathKind,
     *   last_error: ?string,
     *   successes: int,
     *   failures: int
     * }>
     */
    private array $peers = [];

    private ?string $activePeerId = null;
    private float $lastFailoverAt = 0.0;
    private int $failoverCount = 0;

    /** @var list<array{from: ?string, to: string, reason: string, timestamp_monotonic: float}> */
    private array $history = [];

    public function __construct(
        private readonly int $failureThreshold = 3,
        private readonly float $circuitCooldownSeconds = 15.0,
        private readonly float $switchHysteresisSeconds = 5.0,
        private readonly float $ewmaAlpha = 0.3,
        private readonly int $maxHistory = 100,
    ) {
        if ($failureThreshold <= 0) {
            throw new InvalidArgumentException('failureThreshold must be positive.');
        }
        if ($circuitCooldownSeconds < 0.0 || !is_finite($circuitCooldownSeconds)) {
            throw new InvalidArgumentException('circuitCooldownSeconds must be finite and non-negative.');
        }
        if ($switchHysteresisSeconds < 0.0 || !is_finite($switchHysteresisSeconds)) {
            throw new InvalidArgumentException('switchHysteresisSeconds must be finite and non-negative.');
        }
    }

    /**
     * Register or update an exit peer with one or more connectivity path candidates.
     *
     * @param list<PathCandidate> $candidates
     */
    public function registerPeer(
        string $peerId,
        array $candidates,
        int $priority = 100,
        bool $onBattery = false,
        bool $onMetered = false,
    ): void {
        if (trim($peerId) === '' || $candidates === []) {
            throw new InvalidArgumentException('Exit peer requires non-empty peerId and at least one PathCandidate.');
        }

        $existing = $this->peers[$peerId] ?? null;
        $this->peers[$peerId] = [
            'peer_id' => $peerId,
            'candidates' => array_values($candidates),
            'priority' => $priority,
            'on_battery' => $onBattery,
            'on_metered' => $onMetered,
            'ewma_rtt_ms' => $existing['ewma_rtt_ms'] ?? null,
            'consecutive_failures' => $existing['consecutive_failures'] ?? 0,
            'circuit_open_until' => $existing['circuit_open_until'] ?? 0.0,
            'last_selected_path' => $existing['last_selected_path'] ?? null,
            'last_error' => $existing['last_error'] ?? null,
            'successes' => $existing['successes'] ?? 0,
            'failures' => $existing['failures'] ?? 0,
        ];
    }

    public function removePeer(string $peerId): void
    {
        unset($this->peers[$peerId]);
        if ($this->activePeerId === $peerId) {
            $this->activePeerId = null;
        }
    }

    public function activePeerId(): ?string
    {
        return $this->activePeerId;
    }

    public function failoverCount(): int
    {
        return $this->failoverCount;
    }

    /**
     * Select the best healthy exit peer, respecting circuit breakers, battery/metered penalties,
     * EWMA RTT, and switch hysteresis. Returns null only if no peers are registered.
     */
    public function selectPeer(
        bool $avoidMetered = true,
        bool $avoidBattery = true,
        ?float $now = null,
    ): ?string {
        if ($this->peers === []) {
            return null;
        }
        $ts = $now ?? (hrtime(true) / 1e9);

        // Keep the currently active healthy peer during hysteresis window to prevent flapping.
        if (
            $this->activePeerId !== null
            && isset($this->peers[$this->activePeerId])
            && $this->peers[$this->activePeerId]['circuit_open_until'] <= $ts
            && ($ts - $this->lastFailoverAt) < $this->switchHysteresisSeconds
        ) {
            return $this->activePeerId;
        }

        $ranked = $this->rankPeers($avoidMetered, $avoidBattery, $ts);
        $best = $ranked[0];

        if ($this->activePeerId !== null && $this->activePeerId !== $best) {
            $this->recordFailover($this->activePeerId, $best, 'health_or_score_failover', $ts);
        } elseif ($this->activePeerId === null) {
            $this->activePeerId = $best;
            $this->lastFailoverAt = $ts;
        }

        return $best;
    }

    /**
     * Return all registered peers ordered from most preferred to least preferred for sequential failover dialing.
     *
     * @return list<string>
     */
    public function orderedPeers(bool $avoidMetered = true, bool $avoidBattery = true, ?float $now = null): array
    {
        if ($this->peers === []) {
            return [];
        }

        return $this->rankPeers($avoidMetered, $avoidBattery, $now ?? (hrtime(true) / 1e9));
    }

    /**
     * Return candidates for a peer ordered by the TrafficProfile path ladder and candidate priority.
     *
     * @return list<PathCandidate>
     */
    public function orderedCandidatesFor(string $peerId, TrafficProfile $profile = TrafficProfile::Auto): array
    {
        if (!isset($this->peers[$peerId])) {
            return [];
        }

        $ladder = \Valgorithms\Rigmesh\Network\Profile\TrafficProfileConfig::forProfile($profile)->pathLadder;
        $ladderRank = array_flip(array_map(static fn (NetworkPathKind $k): string => $k->value, $ladder));
        $candidates = $this->peers[$peerId]['candidates'];

        usort($candidates, static function (PathCandidate $a, PathCandidate $b) use ($ladderRank): int {
            $ra = $ladderRank[$a->kind->value] ?? 999;
            $rb = $ladderRank[$b->kind->value] ?? 999;
            if ($ra !== $rb) {
                return $ra <=> $rb;
            }

            return $b->priority <=> $a->priority;
        });

        return $candidates;
    }

    public function recordSuccess(string $peerId, NetworkPathKind $pathKind, float $rttMs = 1.0, ?float $now = null): void
    {
        if (!isset($this->peers[$peerId])) {
            return;
        }
        $ts = $now ?? (hrtime(true) / 1e9);
        $entry = &$this->peers[$peerId];
        $entry['consecutive_failures'] = 0;
        $entry['circuit_open_until'] = 0.0;
        $entry['last_selected_path'] = $pathKind;
        $entry['last_error'] = null;
        $entry['successes']++;

        $rtt = max(0.0, $rttMs);
        $entry['ewma_rtt_ms'] = $entry['ewma_rtt_ms'] === null
            ? $rtt
            : (($this->ewmaAlpha * $rtt) + ((1.0 - $this->ewmaAlpha) * $entry['ewma_rtt_ms']));

        if ($this->activePeerId !== null && $this->activePeerId !== $peerId) {
            $this->recordFailover($this->activePeerId, $peerId, 'connected_alternate_exit', $ts);
        } else {
            $this->activePeerId = $peerId;
        }
    }

    /**
     * Record a peer dial or session failure. Returns true if the peer's circuit breaker tripped open.
     */
    public function recordFailure(string $peerId, string $reason = 'connect_failed', ?float $now = null): bool
    {
        if (!isset($this->peers[$peerId])) {
            return false;
        }
        $ts = $now ?? (hrtime(true) / 1e9);
        $safeReason = PrivacySanitizer::sanitizeString($reason);
        $entry = &$this->peers[$peerId];
        $entry['consecutive_failures']++;
        $entry['failures']++;
        $entry['last_error'] = $safeReason;

        if ($entry['consecutive_failures'] >= $this->failureThreshold) {
            $entry['circuit_open_until'] = $ts + $this->circuitCooldownSeconds;
            if ($this->activePeerId === $peerId) {
                $ranked = $this->rankPeers(true, true, $ts);
                foreach ($ranked as $candidateId) {
                    if ($candidateId !== $peerId && $this->peers[$candidateId]['circuit_open_until'] <= $ts) {
                        $this->recordFailover($peerId, $candidateId, 'circuit_opened:' . $safeReason, $ts);
                        break;
                    }
                }
            }

            return true;
        }

        return false;
    }

    public function isCircuitOpen(string $peerId, ?float $now = null): bool
    {
        if (!isset($this->peers[$peerId])) {
            return false;
        }
        $ts = $now ?? (hrtime(true) / 1e9);

        return $this->peers[$peerId]['circuit_open_until'] > $ts;
    }

    /**
     * @return array{
     *   active_peer_id: ?string,
     *   failover_count: int,
     *   peer_count: int,
     *   peers: list<array{
     *     peer_id: string,
     *     priority: int,
     *     circuit_open: bool,
     *     consecutive_failures: int,
     *     ewma_rtt_ms: ?float,
     *     last_path: ?string,
     *     on_battery: bool,
     *     on_metered: bool,
     *     successes: int,
     *     failures: int
     *   }>,
     *   history: list<array{from: ?string, to: string, reason: string, timestamp_monotonic: float}>
     * }
     */
    public function summary(?float $now = null): array
    {
        $ts = $now ?? (hrtime(true) / 1e9);
        $list = [];
        foreach ($this->peers as $entry) {
            $list[] = [
                'peer_id' => $entry['peer_id'],
                'priority' => $entry['priority'],
                'circuit_open' => $entry['circuit_open_until'] > $ts,
                'consecutive_failures' => $entry['consecutive_failures'],
                'ewma_rtt_ms' => $entry['ewma_rtt_ms'] !== null ? round($entry['ewma_rtt_ms'], 2) : null,
                'last_path' => $entry['last_selected_path']?->value,
                'on_battery' => $entry['on_battery'],
                'on_metered' => $entry['on_metered'],
                'successes' => $entry['successes'],
                'failures' => $entry['failures'],
            ];
        }

        return [
            'active_peer_id' => $this->activePeerId,
            'failover_count' => $this->failoverCount,
            'peer_count' => count($this->peers),
            'peers' => $list,
            'history' => $this->history,
        ];
    }

    /**
     * @return list<string>
     */
    private function rankPeers(bool $avoidMetered, bool $avoidBattery, float $ts): array
    {
        $ids = array_keys($this->peers);
        usort($ids, function (string $a, string $b) use ($avoidMetered, $avoidBattery, $ts): int {
            $pa = $this->peers[$a];
            $pb = $this->peers[$b];

            $openA = $pa['circuit_open_until'] > $ts ? 1 : 0;
            $openB = $pb['circuit_open_until'] > $ts ? 1 : 0;
            if ($openA !== $openB) {
                return $openA <=> $openB;
            }

            $penaltyA = ($avoidMetered && $pa['on_metered'] ? 500.0 : 0.0)
                + ($avoidBattery && $pa['on_battery'] ? 250.0 : 0.0)
                + ($pa['consecutive_failures'] * 100.0)
                + ($pa['ewma_rtt_ms'] ?? 20.0)
                - ($pa['priority'] * 0.5);
            $penaltyB = ($avoidMetered && $pb['on_metered'] ? 500.0 : 0.0)
                + ($avoidBattery && $pb['on_battery'] ? 250.0 : 0.0)
                + ($pb['consecutive_failures'] * 100.0)
                + ($pb['ewma_rtt_ms'] ?? 20.0)
                - ($pb['priority'] * 0.5);

            return $penaltyA <=> $penaltyB;
        });

        return $ids;
    }

    private function recordFailover(?string $from, string $to, string $reason, float $ts): void
    {
        $this->activePeerId = $to;
        $this->lastFailoverAt = $ts;
        $this->failoverCount++;
        $this->history[] = [
            'from' => $from,
            'to' => $to,
            'reason' => PrivacySanitizer::sanitizeString($reason),
            'timestamp_monotonic' => $ts,
        ];
        if (count($this->history) > $this->maxHistory) {
            array_shift($this->history);
        }
    }
}
