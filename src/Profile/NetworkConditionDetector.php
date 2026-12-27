<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Profile;

use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;

/**
 * Classifies observed public/private network conditions into a recommended TrafficProfile
 * when the user leaves TrafficProfile::Auto enabled.
 */
final class NetworkConditionDetector
{
    /**
     * @param array{
     *   network_scope?: NetworkScope,
     *   udp_blocked?: bool,
     *   captive_portal_or_dpi_suspected?: bool,
     *   untrusted_public_wifi?: bool,
     *   on_metered_network?: bool,
     *   on_battery?: bool,
     *   packet_loss_percent?: float,
     *   rtt_ms?: float
     * } $signals
     */
    public static function recommend(array $signals, TrafficProfile $requested = TrafficProfile::Auto): TrafficProfileConfig
    {
        if ($requested !== TrafficProfile::Auto) {
            return TrafficProfileConfig::forProfile($requested);
        }

        if (($signals['captive_portal_or_dpi_suspected'] ?? false) === true || ($signals['udp_blocked'] ?? false) === true) {
            return TrafficProfileConfig::forProfile(TrafficProfile::StrictFirewall);
        }

        if (($signals['untrusted_public_wifi'] ?? false) === true) {
            return TrafficProfileConfig::forProfile(TrafficProfile::PublicWifi);
        }

        if (($signals['on_metered_network'] ?? false) === true) {
            return TrafficProfileConfig::forProfile(TrafficProfile::CellularMetered);
        }

        $scope = $signals['network_scope'] ?? null;
        if ($scope === NetworkScope::Bluetooth) {
            return TrafficProfileConfig::forProfile(TrafficProfile::Bluetooth);
        }
        if ($scope === NetworkScope::Loopback || $scope === NetworkScope::Lan) {
            return TrafficProfileConfig::forProfile(TrafficProfile::DirectLan);
        }

        $loss = (float) ($signals['packet_loss_percent'] ?? 0.0);
        $rtt = (float) ($signals['rtt_ms'] ?? 0.0);
        if ($scope === NetworkScope::WanRelayed || $loss >= 3.0 || $rtt >= 180.0) {
            return TrafficProfileConfig::forProfile(TrafficProfile::PublicWifi);
        }

        return TrafficProfileConfig::forProfile(TrafficProfile::Auto);
    }
}
