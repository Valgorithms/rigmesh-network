<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Protocol;

use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

/**
 * RM01 control frame builders for multiplexed rigmesh-network streams and outer session maintenance.
 */
final class NetControlFrame
{
    public const string OP_OPEN = 'net.open';
    public const string OP_READY = 'net.ready';
    public const string OP_ERROR = 'net.error';
    public const string OP_KEEPALIVE = 'net.keepalive';
    public const string OP_KEEPALIVE_ACK = 'net.keepalive_ack';
    public const string OP_REKEY = 'net.rekey';
    public const string OP_REKEY_ACK = 'net.rekey_ack';
    public const string OP_MUX_DATA = 'net.mux';

    public static function open(NetworkRouteKind $kind, string $host, int $port, ?string $routeId = null): Frame
    {
        $header = [
            'op' => self::OP_OPEN,
            'kind' => $kind->value,
            'host' => $host,
            'port' => $port,
        ];
        if ($routeId !== null && $routeId !== '') {
            $header['route_id'] = $routeId;
        }

        return new Frame($header);
    }

    public static function ready(?string $routeId = null): Frame
    {
        $header = ['op' => self::OP_READY];
        if ($routeId !== null && $routeId !== '') {
            $header['route_id'] = PrivacySanitizer::sanitizeString($routeId);
        }

        return new Frame($header);
    }

    public static function error(string $code, string $message): Frame
    {
        return new Frame([
            'op' => self::OP_ERROR,
            'code' => $code,
            'error' => PrivacySanitizer::sanitizeString($message),
        ]);
    }

    public static function keepalive(int $seq): Frame
    {
        return new Frame(['op' => self::OP_KEEPALIVE, 'seq' => $seq]);
    }

    public static function keepaliveAck(int $seq): Frame
    {
        return new Frame(['op' => self::OP_KEEPALIVE_ACK, 'seq' => $seq]);
    }

    public static function rekey(int $epoch): Frame
    {
        return new Frame(['op' => self::OP_REKEY, 'epoch' => $epoch]);
    }

    public static function rekeyAck(int $epoch): Frame
    {
        return new Frame(['op' => self::OP_REKEY_ACK, 'epoch' => $epoch]);
    }
}
