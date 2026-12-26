<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Peripheral;

use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;

/**
 * Standard route presets for securely tunneling peripherals connected to a paired Rigmesh peer.
 */
final class PeripheralRoutePreset
{
    /**
     * @return array<string, array{kind: NetworkRouteKind, default_port: int, transport: string, display_name: string}>
     */
    public static function presets(): array
    {
        return [
            'ipp_printer' => [
                'kind' => NetworkRouteKind::LanForward,
                'default_port' => 631,
                'transport' => 'tcp',
                'display_name' => 'IPP Printer',
            ],
            'raw_printer' => [
                'kind' => NetworkRouteKind::LanForward,
                'default_port' => 9100,
                'transport' => 'tcp',
                'display_name' => 'RAW JetDirect Printer',
            ],
            'adb_device' => [
                'kind' => NetworkRouteKind::Loopback,
                'default_port' => 5037,
                'transport' => 'tcp',
                'display_name' => 'Android ADB Server',
            ],
            'usbip_bus' => [
                'kind' => NetworkRouteKind::Loopback,
                'default_port' => 3240,
                'transport' => 'tcp',
                'display_name' => 'USB/IP Bus Daemon',
            ],
            'serial_rfc2217' => [
                'kind' => NetworkRouteKind::Loopback,
                'default_port' => 2217,
                'transport' => 'tcp',
                'display_name' => 'RFC 2217 Serial Bridge',
            ],
            'hid_bridge' => [
                'kind' => NetworkRouteKind::Loopback,
                'default_port' => 17840,
                'transport' => 'tcp',
                'display_name' => 'Rigmesh HID Bridge',
            ],
            'fah_bastet' => [
                'kind' => NetworkRouteKind::Loopback,
                'default_port' => 7396,
                'transport' => 'tcp',
                'display_name' => 'Folding@home Bastet Control',
            ],
        ];
    }

    /**
     * @return array{kind: NetworkRouteKind, default_port: int, transport: string, display_name: string}|null
     */
    public static function get(string $name): ?array
    {
        $key = strtolower(trim($name));

        return self::presets()[$key] ?? null;
    }
}
