<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Dns;

use FFI;
use Throwable;
use Valgorithms\Rigmesh\Network\Acl\IpRangeMatcher;

/**
 * Cross-OS system DNS nameserver discovery without forbidden `wmic` or PowerShell subprocesses.
 *
 * - POSIX: reads `/etc/resolv.conf`
 * - Windows: invokes `iphlpapi.dll` `GetNetworkParams` in-process via PHP FFI when enabled
 * - Fallback: `['1.1.1.1', '8.8.8.8']`
 */
final class SystemNameserverDiscovery
{
    /** @var list<string> */
    public const array FALLBACK_NAMESERVERS = ['1.1.1.1', '8.8.8.8'];

    private const int ERROR_BUFFER_OVERFLOW = 111;
    private const int ERROR_SUCCESS = 0;

    /**
     * @return list<string>
     */
    public static function discover(): array
    {
        $found = DIRECTORY_SEPARATOR === '\\'
            ? self::discoverWindowsFfi()
            : self::discoverPosixResolvConf();

        return $found !== [] ? $found : self::FALLBACK_NAMESERVERS;
    }

    /**
     * @return list<string>
     */
    private static function discoverPosixResolvConf(string $path = '/etc/resolv.conf'): array
    {
        if (!is_readable($path)) {
            return [];
        }
        $lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) {
            return [];
        }

        $servers = [];
        foreach ($lines as $line) {
            if (preg_match('/^\s*nameserver\s+([^\s#;]+)\r?$/', $line, $m) === 1) {
                $norm = IpRangeMatcher::normalizeIp($m[1]);
                if ($norm !== null && !in_array($norm, $servers, true)) {
                    $servers[] = $norm;
                }
            }
        }

        return $servers;
    }

    /**
     * @return list<string>
     */
    private static function discoverWindowsFfi(): array
    {
        if (!extension_loaded('ffi') || !class_exists(FFI::class)) {
            return [];
        }

        try {
            $ffi = FFI::cdef(
                <<<'C'
                typedef unsigned long DWORD;
                typedef unsigned long ULONG;
                typedef unsigned int UINT;
                typedef struct { char String[16]; } IP_ADDRESS_STRING;
                typedef struct { char String[16]; } IP_MASK_STRING;
                typedef struct _IP_ADDR_STRING {
                    struct _IP_ADDR_STRING* Next;
                    IP_ADDRESS_STRING IpAddress;
                    IP_MASK_STRING IpMask;
                    DWORD Context;
                } IP_ADDR_STRING;
                typedef struct {
                    char HostName[132];
                    char DomainName[132];
                    IP_ADDR_STRING* CurrentDnsServer;
                    IP_ADDR_STRING DnsServerList;
                    UINT NodeType;
                    char ScopeId[260];
                    UINT EnableRouting;
                    UINT EnableProxy;
                    UINT EnableDns;
                } FIXED_INFO;
                DWORD GetNetworkParams(void* pFixedInfo, ULONG* pOutBufLen);
                C,
                'iphlpapi.dll',
            );

            $size = $ffi->new('ULONG');
            $size->cdata = 0;
            $res = $ffi->GetNetworkParams(null, FFI::addr($size));
            if ($res !== self::ERROR_BUFFER_OVERFLOW && $res !== self::ERROR_SUCCESS) {
                return [];
            }

            $bufLen = (int) $size->cdata;
            if ($bufLen < 512 || $bufLen > 1_048_576) {
                return [];
            }

            $buf = $ffi->new("char[{$bufLen}]");
            $res = $ffi->GetNetworkParams($ffi->cast('void*', FFI::addr($buf[0])), FFI::addr($size));
            if ($res !== self::ERROR_SUCCESS) {
                return [];
            }

            $info = $ffi->cast('FIXED_INFO*', FFI::addr($buf[0]));
            $servers = [];
            $node = FFI::addr($info[0]->DnsServerList);
            $hops = 0;

            while ($node !== null && $hops < 32) {
                $hops++;
                $raw = FFI::string($node[0]->IpAddress->String);
                $norm = IpRangeMatcher::normalizeIp($raw);
                if ($norm !== null && $norm !== '0.0.0.0' && !in_array($norm, $servers, true)) {
                    $servers[] = $norm;
                }
                $next = $node[0]->Next;
                if ($next === null || FFI::isNull($next)) {
                    break;
                }
                $node = $next;
            }

            return $servers;
        } catch (Throwable) {
            return [];
        }
    }
}
