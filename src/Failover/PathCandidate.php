<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Failover;

use InvalidArgumentException;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;

/**
 * A single dialable connectivity candidate for reaching a paired Rigmesh peer.
 */
final readonly class PathCandidate
{
    public function __construct(
        public NetworkPathKind $kind,
        public string $uri,
        public int $priority = 100,
        public ?string $tlsServerName = null,
        public ?string $relayTargetPeerId = null,
        public float $timeoutSeconds = 3.0,
    ) {
        if (trim($uri) === '') {
            throw new InvalidArgumentException('PathCandidate URI must not be empty.');
        }
        if ($timeoutSeconds <= 0.0 || !is_finite($timeoutSeconds)) {
            throw new InvalidArgumentException('PathCandidate timeout must be positive and finite.');
        }
    }

    public function usesOuterTls(): bool
    {
        return $this->kind === NetworkPathKind::TlsTcp || $this->kind === NetworkPathKind::BlindRelayTls;
    }

    public function usesRelay(): bool
    {
        return $this->kind === NetworkPathKind::BlindRelayTcp || $this->kind === NetworkPathKind::BlindRelayTls;
    }

    public function usesBluetooth(): bool
    {
        return $this->kind === NetworkPathKind::BluetoothPan || $this->kind === NetworkPathKind::BluetoothRfcomm;
    }

    public function isBluetoothPan(): bool
    {
        return $this->kind === NetworkPathKind::BluetoothPan;
    }

    public function isBluetoothRfcomm(): bool
    {
        return $this->kind === NetworkPathKind::BluetoothRfcomm;
    }
}
