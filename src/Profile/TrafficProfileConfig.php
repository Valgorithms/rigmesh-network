<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Profile;

use Valgorithms\Rigmesh\Protocol\Enum\CipherSuite;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Security\SecureSession;

/**
 * Concrete encryption, padding, MTU/chunking, keepalive, rekey, and path-ladder configuration
 * resolved from a TrafficProfile for a given network condition.
 */
final readonly class TrafficProfileConfig
{
    /**
     * @param list<CipherSuite> $preferredCiphers
     * @param list<NetworkPathKind> $pathLadder
     */
    public function __construct(
        public TrafficProfile $profile,
        public array $preferredCiphers,
        public array $pathLadder,
        public int $paddingBucketBytes,
        public int $maxChunkBytes,
        public int $keepaliveSeconds,
        public int $rekeyAfterBytes,
        public int $rekeyAfterPackets,
        public bool $requireOuterTls,
    ) {
    }

    public static function forProfile(TrafficProfile $profile): self
    {
        $available = SecureSession::supportedCipherSuites();
        $filter = static function (array $desired) use ($available): array {
            $out = [];
            foreach ($desired as $suite) {
                if (in_array($suite, $available, true)) {
                    $out[] = $suite;
                }
            }

            return $out !== [] ? $out : [CipherSuite::XChaCha20Poly1305];
        };

        return match ($profile) {
            TrafficProfile::DirectLan => new self(
                profile: TrafficProfile::DirectLan,
                preferredCiphers: $filter([CipherSuite::Aegis256, CipherSuite::Aes256Gcm, CipherSuite::XChaCha20Poly1305]),
                pathLadder: [
                    NetworkPathKind::DirectLanTcp,
                    NetworkPathKind::DirectWanTcp,
                    NetworkPathKind::TlsTcp,
                    NetworkPathKind::BlindRelayTls,
                ],
                paddingBucketBytes: 0,
                maxChunkBytes: 65_536,
                keepaliveSeconds: 60,
                rekeyAfterBytes: 1_073_741_824, // 1 GiB
                rekeyAfterPackets: 2_000_000,
                requireOuterTls: false,
            ),
            TrafficProfile::PublicWifi => new self(
                profile: TrafficProfile::PublicWifi,
                preferredCiphers: $filter([CipherSuite::XChaCha20Poly1305, CipherSuite::Aes256Gcm, CipherSuite::Aegis256]),
                pathLadder: [
                    NetworkPathKind::TlsTcp,
                    NetworkPathKind::BlindRelayTls,
                    NetworkPathKind::DirectWanUdp,
                    NetworkPathKind::DirectWanTcp,
                    NetworkPathKind::BlindRelayTcp,
                ],
                paddingBucketBytes: 256,
                maxChunkBytes: 16_384,
                keepaliveSeconds: 25,
                rekeyAfterBytes: 268_435_456, // 256 MiB
                rekeyAfterPackets: 500_000,
                requireOuterTls: true,
            ),
            TrafficProfile::StrictFirewall => new self(
                profile: TrafficProfile::StrictFirewall,
                preferredCiphers: $filter([CipherSuite::XChaCha20Poly1305, CipherSuite::Aes256Gcm]),
                pathLadder: [
                    NetworkPathKind::TlsTcp,
                    NetworkPathKind::BlindRelayTls,
                    NetworkPathKind::BlindRelayTcp,
                ],
                paddingBucketBytes: 512,
                maxChunkBytes: 16_384,
                keepaliveSeconds: 15,
                rekeyAfterBytes: 134_217_728, // 128 MiB
                rekeyAfterPackets: 250_000,
                requireOuterTls: true,
            ),
            TrafficProfile::CellularMetered => new self(
                profile: TrafficProfile::CellularMetered,
                preferredCiphers: $filter([CipherSuite::XChaCha20Poly1305, CipherSuite::Aes256Gcm]),
                pathLadder: [
                    NetworkPathKind::DirectWanUdp,
                    NetworkPathKind::TlsTcp,
                    NetworkPathKind::BlindRelayTls,
                    NetworkPathKind::BlindRelayTcp,
                ],
                paddingBucketBytes: 0,
                maxChunkBytes: 1_200, // Cellular MTU-safe payload
                keepaliveSeconds: 45,
                rekeyAfterBytes: 268_435_456,
                rekeyAfterPackets: 500_000,
                requireOuterTls: false,
            ),
            TrafficProfile::Bluetooth => new self(
                profile: TrafficProfile::Bluetooth,
                preferredCiphers: $filter([CipherSuite::XChaCha20Poly1305, CipherSuite::Aes256Gcm]),
                pathLadder: [
                    NetworkPathKind::BluetoothPan,
                    NetworkPathKind::BluetoothRfcomm,
                    NetworkPathKind::DirectLanTcp,
                    NetworkPathKind::TlsTcp,
                    NetworkPathKind::BlindRelayTls,
                ],
                paddingBucketBytes: 0,
                maxChunkBytes: 1_024, // Bluetooth EDR RFCOMM/BNEP-friendly payload
                keepaliveSeconds: 45,
                rekeyAfterBytes: 134_217_728, // 128 MiB
                rekeyAfterPackets: 250_000,
                requireOuterTls: false,
            ),
            TrafficProfile::Auto => new self(
                profile: TrafficProfile::Auto,
                preferredCiphers: $filter([CipherSuite::Aes256Gcm, CipherSuite::XChaCha20Poly1305, CipherSuite::Aegis256]),
                pathLadder: [
                    NetworkPathKind::DirectLanTcp,
                    NetworkPathKind::DirectWanUdp,
                    NetworkPathKind::DirectWanTcp,
                    NetworkPathKind::TlsTcp,
                    NetworkPathKind::BluetoothPan,
                    NetworkPathKind::BluetoothRfcomm,
                    NetworkPathKind::BlindRelayTcp,
                    NetworkPathKind::BlindRelayTls,
                ],
                paddingBucketBytes: 0,
                maxChunkBytes: 32_768,
                keepaliveSeconds: 30,
                rekeyAfterBytes: 268_435_456,
                rekeyAfterPackets: 1_000_000,
                requireOuterTls: false,
            ),
        };
    }
}
