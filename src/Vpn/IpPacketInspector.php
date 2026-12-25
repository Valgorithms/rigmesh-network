<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Vpn;

use Valgorithms\Rigmesh\Network\Acl\IpRangeMatcher;
use Valgorithms\Rigmesh\Network\Acl\LanTargetRule;
use Valgorithms\Rigmesh\Security\SharePolicy;

/**
 * Pure-PHP IPv4/IPv6 packet header inspector and SharePolicy destination guard for L3 VPN exit nodes.
 *
 * Ensures raw L3 packets routed through an exit peer cannot bypass emergency stop, allowVpnExit,
 * SSRF non-public destination blocks, explicit LAN allowlists, or allowedProxyPorts.
 */
final class IpPacketInspector
{
    public const int PROTO_TCP = 6;
    public const int PROTO_UDP = 17;

    /**
     * @return array{version: int, protocol: int, src_ip: string, dst_ip: string, dst_port: ?int, length: int}|null
     */
    public static function inspect(string $rawIpPacket): ?array
    {
        $len = strlen($rawIpPacket);
        if ($len < 20) {
            return null;
        }

        $firstByte = ord($rawIpPacket[0]);
        $version = ($firstByte >> 4) & 0x0F;

        if ($version === 4) {
            $ihl = ($firstByte & 0x0F) * 4;
            if ($ihl < 20 || $ihl > $len) {
                return null;
            }
            /** @var array{1: int} $totalLenArr */
            $totalLenArr = unpack('n', substr($rawIpPacket, 2, 2));
            $totalLen = $totalLenArr[1];
            if ($totalLen < $ihl || $totalLen > $len) {
                return null;
            }

            $protocol = ord($rawIpPacket[9]);
            $srcIp = @inet_ntop(substr($rawIpPacket, 12, 4));
            $dstIp = @inet_ntop(substr($rawIpPacket, 16, 4));
            if (!is_string($srcIp) || !is_string($dstIp)) {
                return null;
            }

            $dstPort = null;
            if (($protocol === self::PROTO_TCP || $protocol === self::PROTO_UDP) && $totalLen >= $ihl + 4) {
                /** @var array{1: int} $portArr */
                $portArr = unpack('n', substr($rawIpPacket, $ihl + 2, 2));
                $dstPort = $portArr[1];
            }

            return [
                'version' => 4,
                'protocol' => $protocol,
                'src_ip' => $srcIp,
                'dst_ip' => $dstIp,
                'dst_port' => $dstPort,
                'length' => $totalLen,
            ];
        }

        if ($version === 6) {
            if ($len < 40) {
                return null;
            }
            /** @var array{1: int} $payloadLenArr */
            $payloadLenArr = unpack('n', substr($rawIpPacket, 4, 2));
            $payloadLen = $payloadLenArr[1];
            $totalLen = 40 + $payloadLen;
            if ($totalLen > $len) {
                return null;
            }

            $protocol = ord($rawIpPacket[6]);
            $srcIp = @inet_ntop(substr($rawIpPacket, 8, 16));
            $dstIp = @inet_ntop(substr($rawIpPacket, 24, 16));
            if (!is_string($srcIp) || !is_string($dstIp)) {
                return null;
            }

            $dstPort = null;
            if (($protocol === self::PROTO_TCP || $protocol === self::PROTO_UDP) && $totalLen >= 44) {
                /** @var array{1: int} $portArr */
                $portArr = unpack('n', substr($rawIpPacket, 42, 2));
                $dstPort = $portArr[1];
            }

            return [
                'version' => 6,
                'protocol' => $protocol,
                'src_ip' => $srcIp,
                'dst_ip' => $dstIp,
                'dst_port' => $dstPort,
                'length' => $totalLen,
            ];
        }

        return null;
    }

    /**
     * Validate whether a raw IP packet is permitted to exit this host under $policy and explicit $lanRules.
     *
     * @param list<LanTargetRule> $lanRules
     * @return array{allowed: bool, code: string, reason: string, info: ?array{version: int, protocol: int, src_ip: string, dst_ip: string, dst_port: ?int, length: int}}
     */
    public static function isDestinationAllowed(
        string $rawIpPacket,
        SharePolicy $policy,
        array $lanRules = [],
        bool $allowTestNonPublicOverride = false,
    ): array {
        $info = self::inspect($rawIpPacket);
        if ($info === null) {
            return [
                'allowed' => false,
                'code' => 'malformed_packet',
                'reason' => 'Malformed or truncated IP packet dropped.',
                'info' => null,
            ];
        }

        if ($policy->isEmergencyStopped()) {
            return [
                'allowed' => false,
                'code' => 'policy_denied',
                'reason' => 'Emergency stop is active on this host.',
                'info' => $info,
            ];
        }

        if (!$policy->allowVpnExit) {
            return [
                'allowed' => false,
                'code' => 'policy_denied',
                'reason' => 'L3 VPN exit routing is disabled by host SharePolicy.',
                'info' => $info,
            ];
        }

        $lanMatched = false;
        if ($info['dst_port'] !== null) {
            foreach ($lanRules as $rule) {
                if ($rule->matches($info['dst_ip'], $info['dst_port'])) {
                    $lanMatched = true;
                    break;
                }
            }
        }

        if (!$allowTestNonPublicOverride && IpRangeMatcher::isNonPublic($info['dst_ip']) && !$lanMatched) {
            return [
                'allowed' => false,
                'code' => 'ssrf_blocked',
                'reason' => 'Blocked non-public/private destination packet on VPN exit (SSRF guard).',
                'info' => $info,
            ];
        }

        if (
            !$lanMatched
            && ($info['protocol'] === self::PROTO_TCP || $info['protocol'] === self::PROTO_UDP)
            && $info['dst_port'] !== null
            && $policy->allowedProxyPorts !== []
            && !in_array($info['dst_port'], $policy->allowedProxyPorts, true)
        ) {
            return [
                'allowed' => false,
                'code' => 'policy_denied',
                'reason' => "VPN destination port {$info['dst_port']} is not allowlisted.",
                'info' => $info,
            ];
        }

        return [
            'allowed' => true,
            'code' => 'ok',
            'reason' => 'Authorized.',
            'info' => $info,
        ];
    }
}
