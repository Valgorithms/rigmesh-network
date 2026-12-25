<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Protocol;

use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

/**
 * RM01 control frame builders for multiplexed rigmesh-network streams and outer session maintenance.
 */
final class NetControlFrame
{
    public const int MAX_CONTROL_FRAME_BYTES = 16_384;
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

    /**
     * Extract at most ONE leading RM01 control frame from $buffer, leaving any trailing raw
     * application protocol bytes (e.g. SSH/SMTP banners or pipelined TLS/HTTP bytes) untouched.
     */
    public static function drainOne(
        string &$buffer,
        FrameCodec $codec,
        int $maxFrameBytes = self::MAX_CONTROL_FRAME_BYTES,
    ): ?Frame {
        $len = strlen($buffer);
        if ($len === 0) {
            return null;
        }
        if ($len < 4) {
            if (!str_starts_with(FrameCodec::MAGIC, $buffer)) {
                throw new RuntimeException('Invalid control frame magic.');
            }

            return null;
        }
        if (substr($buffer, 0, 4) !== FrameCodec::MAGIC) {
            throw new RuntimeException('Invalid control frame magic.');
        }
        if ($len < FrameCodec::PREFIX_BYTES) {
            return null;
        }

        /** @var array{1: int, 2: int} $lengths */
        $lengths = unpack('N2', substr($buffer, 4, 8));
        $headerLen = $lengths[1];
        $payloadLen = $lengths[2];

        if ($headerLen <= 0 || $payloadLen < 0) {
            throw new RuntimeException('Invalid control frame lengths.');
        }
        $frameSize = FrameCodec::PREFIX_BYTES + $headerLen + $payloadLen;
        if ($frameSize > $maxFrameBytes) {
            throw new RuntimeException("Control frame exceeds maximum size ({$frameSize} > {$maxFrameBytes}).");
        }
        if ($len < $frameSize) {
            return null;
        }

        $raw = substr($buffer, 0, $frameSize);
        $buffer = substr($buffer, $frameSize);

        return $codec->decodeSingle($raw);
    }
}
