<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Tests;

use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Network\Acl\IpRangeMatcher;
use Valgorithms\Rigmesh\Network\Acl\LanTargetRule;
use Valgorithms\Rigmesh\Network\Acl\TargetAuthorizer;
use Valgorithms\Rigmesh\Network\Dns\StaticDnsResolver;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;

final class IpRangeAndAuthorizerTest extends TestCase
{
    public function testSsrfClassifierBlocksAllNonPublicAndMappedIpv6Ranges(): void
    {
        $blocked = [
            '0.0.0.0',
            '10.0.0.1',
            '100.64.0.1',
            '127.0.0.1',
            '127.99.0.1',
            '169.254.169.254',
            '172.16.5.4',
            '192.168.1.50',
            '224.0.0.1',
            '255.255.255.255',
            '192.88.99.1',
            '::',
            '::1',
            '::127.0.0.1',
            '::169.254.169.254',
            '::ffff:0:127.0.0.1',
            '2001:10::1',
            '2001:20::1',
            'fec0::1',
            '2001::1',
            '2002:7f00:0001::1',
            '2002:a9fe:a9fe::1',
            '3fff::1',
            'fc00::1',
            'fd12:3456:789a::1',
            'fe80::1',
            'fe80::1%eth0',
            'ff02::1',
            '64:ff9b::127.0.0.1',
            '::ffff:127.0.0.1',
            '::ffff:169.254.169.254',
            '::ffff:10.0.0.5',
            'not-an-ip',
        ];
        foreach ($blocked as $addr) {
            self::assertTrue(IpRangeMatcher::isNonPublic($addr), "Expected non-public rejection for {$addr}");
        }
        self::assertSame('fe80::1', IpRangeMatcher::normalizeIp('fe80::1%eth0'));
        self::assertTrue(IpRangeMatcher::isLoopbackOrUnspecified('127.0.0.1'));
        self::assertTrue(IpRangeMatcher::isLoopbackOrUnspecified('0.0.0.0'));
        self::assertTrue(IpRangeMatcher::isLoopbackOrUnspecified('::1'));
        self::assertTrue(IpRangeMatcher::isLoopbackOrUnspecified('::'));
        self::assertFalse(IpRangeMatcher::isLoopbackOrUnspecified('93.184.216.34'));

        // Public global addresses must be allowed.
        foreach (['1.1.1.1', '8.8.8.8', '93.184.216.34', '2606:4700:4700::1111'] as $pub) {
            self::assertFalse(IpRangeMatcher::isNonPublic($pub), "Expected public acceptance for {$pub}");
        }
    }

    public function testLanTargetRuleParsingAndMatching(): void
    {
        $single = LanTargetRule::parse('192.168.1.50:9100');
        self::assertTrue($single->matches('192.168.1.50', 9100));
        self::assertTrue($single->matches('::ffff:192.168.1.50', 9100));
        self::assertFalse($single->matches('192.168.1.50', 9101));
        self::assertFalse($single->matches('192.168.1.51', 9100));

        // IPv4-mapped IPv6 CIDR prefixes (/96..128) match canonical IPv4 and mapped IPv6 without throwing.
        self::assertTrue(IpRangeMatcher::matchesCidr('192.168.1.50', '::ffff:192.168.1.0/120'));
        self::assertTrue(IpRangeMatcher::matchesCidr('::ffff:192.168.1.50', '::ffff:192.168.1.0/120'));
        self::assertFalse(IpRangeMatcher::matchesCidr('192.168.2.50', '::ffff:192.168.1.0/120'));

        $cidr = LanTargetRule::parse('10.20.0.0/16:80,443,8000-8010');
        self::assertTrue($cidr->matches('10.20.99.4', 443));
        self::assertTrue($cidr->matches('10.20.1.2', 8005));
        self::assertFalse($cidr->matches('10.20.1.2', 8011));
        self::assertFalse($cidr->matches('10.21.1.2', 443));
    }

    public function testTargetAuthorizerRejectsSplitRecordDnsRebindingAndHonorsAllowlists(): void
    {
        $peerId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $peer = $trust->trust($peerId->publicKey, 'laptop', [
            CapabilityScope::NetTunnelLoopback,
            CapabilityScope::NetLanForward,
            CapabilityScope::NetInternetProxy,
        ]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [
                CapabilityScope::NetTunnelLoopback,
                CapabilityScope::NetLanForward,
                CapabilityScope::NetInternetProxy,
            ],
            allowedTunnelPorts: [8080],
            allowedLanTargets: ['192.168.1.50:631'],
            allowInternetProxy: true,
            allowedProxyPorts: [80, 443],
        );

        $dns = new StaticDnsResolver([
            'public.example' => ['93.184.216.34'],
            'split-ssrf.example' => ['93.184.216.34', '169.254.169.254'],
            'mapped-ssrf.example' => ['::ffff:127.0.0.1'],
            'printer.lan' => ['192.168.1.50'],
            'nas.lan' => ['192.168.1.99'],
        ]);

        $auth = new TargetAuthorizer($policy, $dns);

        $res = null;
        $auth->authorize($peer, NetworkRouteKind::InternetProxy, 'public.example', 443)->then(static function (array $r) use (&$res): void {
            $res = $r;
        });
        self::assertTrue($res['allowed']);
        self::assertSame('93.184.216.34', $res['dial_ip']);

        // Split-record DNS (1 public + 1 private metadata IP) MUST be rejected entirely.
        $auth->authorize($peer, NetworkRouteKind::InternetProxy, 'split-ssrf.example', 443)->then(static function (array $r) use (&$res): void {
            $res = $r;
        });
        self::assertFalse($res['allowed']);
        self::assertSame('ssrf_blocked', $res['code']);

        // IPv4-mapped IPv6 loopback MUST be rejected.
        $auth->authorize($peer, NetworkRouteKind::InternetProxy, 'mapped-ssrf.example', 443)->then(static function (array $r) use (&$res): void {
            $res = $r;
        });
        self::assertFalse($res['allowed']);
        self::assertSame('ssrf_blocked', $res['code']);

        // Allowlisted LAN peripheral succeeds; non-allowlisted LAN host fails.
        $auth->authorize($peer, NetworkRouteKind::LanForward, 'printer.lan', 631)->then(static function (array $r) use (&$res): void {
            $res = $r;
        });
        self::assertTrue($res['allowed']);
        self::assertSame('192.168.1.50', $res['dial_ip']);

        $auth->authorize($peer, NetworkRouteKind::LanForward, 'nas.lan', 631)->then(static function (array $r) use (&$res): void {
            $res = $r;
        });
        self::assertFalse($res['allowed']);
        self::assertSame('policy_denied', $res['code']);
    }
}
