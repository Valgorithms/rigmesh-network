<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Limiter;

use InvalidArgumentException;

/**
 * Pure non-blocking token-bucket bandwidth limiter enforcing SharePolicy::$maxProxyBitrateKbps.
 */
final class TokenBucketLimiter
{
    private float $tokensBytes;
    private float $lastRefillSeconds;
    private readonly float $bytesPerSecond;
    private readonly float $burstBytes;

    public function __construct(
        int $maxBitrateKbps,
        float $burstSeconds = 0.25,
        ?float $nowSeconds = null,
    ) {
        if ($maxBitrateKbps < 0) {
            throw new InvalidArgumentException('maxBitrateKbps must be non-negative.');
        }
        $this->bytesPerSecond = $maxBitrateKbps > 0 ? ($maxBitrateKbps * 1000.0) / 8.0 : 0.0;
        $this->burstBytes = $this->bytesPerSecond > 0.0
            ? max(16_384.0, $this->bytesPerSecond * max(0.05, $burstSeconds))
            : 0.0;
        $this->tokensBytes = $this->burstBytes;
        $this->lastRefillSeconds = $nowSeconds ?? (hrtime(true) / 1e9);
    }

    public function isUnlimited(): bool
    {
        return $this->bytesPerSecond <= 0.0;
    }

    /**
     * Consume $bytes from the bucket. Returns the delay in seconds before the next write
     * should proceed (0.0 when tokens were immediately available).
     */
    public function consume(int $bytes, ?float $nowSeconds = null): float
    {
        if ($this->bytesPerSecond <= 0.0 || $bytes <= 0) {
            return 0.0;
        }

        $now = $nowSeconds ?? (hrtime(true) / 1e9);
        $elapsed = max(0.0, $now - $this->lastRefillSeconds);
        $this->lastRefillSeconds = $now;
        $this->tokensBytes = min($this->burstBytes, $this->tokensBytes + ($elapsed * $this->bytesPerSecond));

        if ($this->tokensBytes >= $bytes) {
            $this->tokensBytes -= $bytes;

            return 0.0;
        }

        $deficit = $bytes - $this->tokensBytes;
        $this->tokensBytes = 0.0;

        return $deficit / $this->bytesPerSecond;
    }
}
