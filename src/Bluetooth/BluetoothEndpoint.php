<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Bluetooth;

use InvalidArgumentException;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Transport\BluetoothTransport;

/**
 * Validated Bluetooth PAN or RFCOMM SPP connectivity endpoint.
 * Raw Bluetooth MAC addresses and IPs are never emitted by toSafeString().
 */
final readonly class BluetoothEndpoint
{
    public function __construct(
        public NetworkPathKind $kind,
        public ?string $mac = null,
        public ?int $channel = null,
        public string $uuid = BluetoothTransport::RIGMESH_SPP_UUID,
        public ?string $panHost = null,
        public ?int $panPort = null,
    ) {
        if ($kind === NetworkPathKind::BluetoothRfcomm) {
            if ($mac === null || BluetoothTransport::normalizeMac($mac) === null) {
                throw new InvalidArgumentException('Bluetooth RFCOMM endpoint requires a valid 48-bit Bluetooth address.');
            }
            if ($channel !== null && !BluetoothTransport::isValidRfcommChannel($channel)) {
                throw new InvalidArgumentException('Bluetooth RFCOMM channel must be between 1 and 30.');
            }
            if (!BluetoothTransport::isValidUuid($uuid)) {
                throw new InvalidArgumentException('Bluetooth RFCOMM service UUID is invalid.');
            }
        } elseif ($kind === NetworkPathKind::BluetoothPan) {
            if ($panHost === null || trim($panHost) === '' || $panPort === null || $panPort < 1 || $panPort > 65535) {
                throw new InvalidArgumentException('Bluetooth PAN endpoint requires a valid host and TCP port.');
            }
        } else {
            throw new InvalidArgumentException('BluetoothEndpoint only accepts BluetoothPan or BluetoothRfcomm path kinds.');
        }
    }

    public static function rfcomm(
        string $mac,
        ?int $channel = null,
        string $uuid = BluetoothTransport::RIGMESH_SPP_UUID,
    ): self {
        $normalized = BluetoothTransport::normalizeMac($mac);
        if ($normalized === null) {
            throw new InvalidArgumentException('Invalid Bluetooth MAC address.');
        }

        return new self(
            kind: NetworkPathKind::BluetoothRfcomm,
            mac: $normalized,
            channel: $channel,
            uuid: strtolower(trim($uuid)),
        );
    }

    public static function pan(string $host, int $port): self
    {
        return new self(
            kind: NetworkPathKind::BluetoothPan,
            panHost: trim($host),
            panPort: $port,
        );
    }

    /**
     * Parse `bt+rfcomm://<BD_ADDR>[/<channel|uuid>]` or `bt+pan://<host>:<port>`.
     */
    public static function parse(string $uri): self
    {
        $trimmed = trim($uri);
        if (preg_match('/^bt\+rfcomm:\/\/([^\/?#]+)(?:\/([^?#]*))?(?:\?([^#]*))?$/i', $trimmed, $m) === 1) {
            $mac = BluetoothTransport::normalizeMac($m[1]);
            if ($mac === null) {
                throw new InvalidArgumentException('Invalid Bluetooth RFCOMM address in URI.');
            }

            $channel = null;
            $uuid = BluetoothTransport::RIGMESH_SPP_UUID;
            $suffix = trim((string) ($m[2] ?? ''));
            if ($suffix !== '') {
                if (ctype_digit($suffix)) {
                    $channel = (int) $suffix;
                } elseif (BluetoothTransport::isValidUuid($suffix)) {
                    $uuid = strtolower($suffix);
                } else {
                    throw new InvalidArgumentException('Invalid Bluetooth RFCOMM path segment (expected channel 1-30 or UUID).');
                }
            }

            $query = (string) ($m[3] ?? '');
            if ($query !== '') {
                $params = [];
                parse_str($query, $params);
                if (isset($params['channel']) && is_string($params['channel']) && $params['channel'] !== '') {
                    if (!ctype_digit($params['channel'])) {
                        throw new InvalidArgumentException('Invalid Bluetooth RFCOMM channel query parameter.');
                    }
                    $channel = (int) $params['channel'];
                }
                if (isset($params['uuid']) && is_string($params['uuid']) && trim($params['uuid']) !== '') {
                    $uuid = strtolower(trim($params['uuid']));
                }
            }

            return new self(
                kind: NetworkPathKind::BluetoothRfcomm,
                mac: $mac,
                channel: $channel,
                uuid: $uuid,
            );
        }

        if (preg_match('/^bt\+pan:\/\/(.+)$/i', $trimmed, $m) === 1) {
            $rest = trim($m[1]);
            $parts = parse_url('tcp://' . $rest);
            $host = is_array($parts) ? (string) ($parts['host'] ?? '') : '';
            $port = is_array($parts) ? (int) ($parts['port'] ?? 0) : 0;
            if ($host === '' || $port < 1 || $port > 65535) {
                throw new InvalidArgumentException('Invalid Bluetooth PAN URI (expected bt+pan://<host>:<port>).');
            }

            return self::pan(trim($host, '[]'), $port);
        }

        throw new InvalidArgumentException('Unsupported Bluetooth URI scheme (expected bt+rfcomm:// or bt+pan://).');
    }

    public function toDialTcpUri(): string
    {
        if ($this->kind !== NetworkPathKind::BluetoothPan || $this->panHost === null || $this->panPort === null) {
            throw new InvalidArgumentException('Only Bluetooth PAN endpoints have a TCP dial URI.');
        }

        return str_contains($this->panHost, ':')
            ? "tcp://[{$this->panHost}]:{$this->panPort}"
            : "tcp://{$this->panHost}:{$this->panPort}";
    }

    /**
     * Public-safe representation with Bluetooth MAC and IP addresses redacted.
     */
    public function toSafeString(): string
    {
        if ($this->kind === NetworkPathKind::BluetoothRfcomm) {
            $chan = $this->channel !== null ? "/{$this->channel}" : '';

            return "bt+rfcomm://[REDACTED_MAC]{$chan}?uuid={$this->uuid}";
        }

        $safeHost = PrivacySanitizer::sanitizeString((string) $this->panHost);

        return "bt+pan://{$safeHost}:{$this->panPort}";
    }
}
