<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Network\Dns\StaticDnsResolver;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\NetworkClient;
use Valgorithms\Rigmesh\Network\NetworkServer;
use Valgorithms\Rigmesh\Network\Protocol\NetControlFrame;
use Valgorithms\Rigmesh\Network\Tunnel\MultiplexedTunnelClient;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\ProxyProtocol;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;

final class NetworkIntegrationTest extends TestCase
{
    public function testMultiplexedLoopbackNamedRouteTlsFallbackAndRekey(): void
    {
        $loop = new StreamSelectLoop();
        $echo = new SocketServer('127.0.0.1:0', [], $loop);
        $echoPort = (int) parse_url((string) $echo->getAddress(), PHP_URL_PORT);
        $echo->on('connection', static function (ConnectionInterface $conn): void {
            $conn->on('data', static function (string $d) use ($conn): void {
                $conn->write($d);
            });
        });

        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'laptop', [
            CapabilityScope::NetObserve,
            CapabilityScope::NetTunnelLoopback,
            CapabilityScope::NetLanForward,
        ]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'home-pc', [CapabilityScope::NetObserve]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetTunnelLoopback, CapabilityScope::NetLanForward],
            allowedTunnelPorts: [$echoPort],
            allowedLanTargets: ["127.0.0.1:{$echoPort}"],
        );

        $server = new NetworkServer(
            identity: $serverId,
            trustStore: $serverTrust,
            policy: $policy,
            loop: $loop,
            defaultProfile: TrafficProfile::PublicWifi,
        );
        // Listen ONLY on TLS to prove fallback from a dead plain TCP candidate to outer TLS 1.3!
        $tlsAddr = $server->listenTls('127.0.0.1:0');
        $server->registerRoute('printer-mock', 'Office Printer', NetworkRouteKind::LanForward, '127.0.0.1', $echoPort);

        $client = new NetworkClient($clientId, $clientTrust, $loop);
        $client->registerPeer($serverId->peerId, [
            new PathCandidate(NetworkPathKind::DirectLanTcp, '127.0.0.1:1', priority: 100), // Dead port -> must fall back
            new PathCandidate(NetworkPathKind::TlsTcp, $tlsAddr, priority: 90, tlsServerName: 'rigmesh.local'),
        ]);

        $fwd = $client->openPortForward(
            peerId: $serverId->peerId,
            localPort: 0,
            kind: NetworkRouteKind::LanForward,
            routeId: 'printer-mock',
            profile: TrafficProfile::PublicWifi,
        );

        // Open 2 concurrent connections over the single multiplexed TLS+AEAD session (>64 KB each).
        $payloadA = str_repeat('STREAM-A-', 9_000);
        $payloadB = str_repeat('STREAM-B-', 9_000);
        $recvA = '';
        $recvB = '';
        $done = 0;

        $timer = $loop->addTimer(8.0, static fn () => $loop->stop());
        $connector = new Connector(['dns' => false, 'timeout' => 5.0], $loop);

        $connector->connect('127.0.0.1:' . $fwd->localPort)->then(
            static function (ConnectionInterface $conn) use ($payloadA, &$recvA, &$done, $loop): void {
                $conn->on('data', static function (string $c) use (&$recvA, $payloadA, $conn, &$done, $loop): void {
                    $recvA .= $c;
                    if (strlen($recvA) >= strlen($payloadA)) {
                        $conn->close();
                        if (++$done >= 2) {
                            $loop->stop();
                        }
                    }
                });
                $conn->write($payloadA);
            },
        );
        $connector->connect('127.0.0.1:' . $fwd->localPort)->then(
            static function (ConnectionInterface $conn) use ($payloadB, &$recvB, &$done, $loop): void {
                $conn->on('data', static function (string $c) use (&$recvB, $payloadB, $conn, &$done, $loop): void {
                    $recvB .= $c;
                    if (strlen($recvB) >= strlen($payloadB)) {
                        $conn->close();
                        if (++$done >= 2) {
                            $loop->stop();
                        }
                    }
                });
                $conn->write($payloadB);
            },
        );

        $loop->run();
        $loop->cancelTimer($timer);

        self::assertSame($payloadA, $recvA);
        self::assertSame($payloadB, $recvB);
        self::assertSame(1, $server->activePeers()); // Both streams multiplexed over 1 peer connection!

        $sess = $client->sessionFor($serverId->peerId);
        self::assertNotNull($sess);
        self::assertSame(NetworkPathKind::TlsTcp, $sess->activePathKind());
        self::assertSame(256, $sess->activePaddingBucketBytes());

        // Trigger live session rekey and confirm post-rekey stream still works cleanly.
        $sess->triggerRekey();
        $rekeyReply = '';
        $timer2 = $loop->addTimer(5.0, static fn () => $loop->stop());
        $loop->addTimer(0.1, static function () use ($connector, $fwd, &$rekeyReply, $loop): void {
            $connector->connect('127.0.0.1:' . $fwd->localPort)->then(
                static function (ConnectionInterface $conn) use (&$rekeyReply, $loop): void {
                    $conn->on('data', static function (string $c) use (&$rekeyReply, $conn, $loop): void {
                        $rekeyReply .= $c;
                        if ($rekeyReply === 'post-rekey-ok') {
                            $conn->close();
                            $loop->stop();
                        }
                    });
                    $conn->write('post-rekey-ok');
                },
            );
        });
        $loop->run();
        $loop->cancelTimer($timer2);
        self::assertSame('post-rekey-ok', $rekeyReply);
        self::assertGreaterThanOrEqual(1, $sess->rekeyEpoch());

        $client->closeAll();
        $server->close();
        $echo->close();
    }

    public function testSocks5AndHttpConnectProxyWithSsrfDefenseAndExitFailover(): void
    {
        $loop = new StreamSelectLoop();
        $mockPublicServer = new SocketServer('127.0.0.1:0', [], $loop);
        $mockPublicPort = (int) parse_url((string) $mockPublicServer->getAddress(), PHP_URL_PORT);
        $mockPublicServer->on('connection', static function (ConnectionInterface $conn): void {
            $conn->on('data', static function (string $d) use ($conn): void {
                $conn->write('EXIT-OK:' . $d);
            });
        });

        // Custom dialer that intercepts public test IP 93.184.216.34:443 -> local mock server (100% offline!).
        $realConnector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);
        $mockPublicDialer = new class($realConnector, $mockPublicPort) implements ConnectorInterface {
            public int $privateDialAttempts = 0;

            public function __construct(
                private readonly Connector $inner,
                private readonly int $localMockPort,
            ) {
            }

            public function connect($uri): PromiseInterface
            {
                if ($uri === 'tcp://93.184.216.34:443') {
                    return $this->inner->connect('tcp://127.0.0.1:' . $this->localMockPort);
                }
                $this->privateDialAttempts++;

                return $this->inner->connect($uri);
            }
        };

        $dns = new StaticDnsResolver([
            'public.example' => ['93.184.216.34'],
            'metadata.internal' => ['169.254.169.254'],
        ]);

        $deadPeerId = DeviceIdentity::generate();
        $liveExitId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();

        $exitTrust = new TrustStore();
        $exitTrust->trust($clientId->publicKey, 'laptop', [CapabilityScope::NetInternetProxy]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($deadPeerId->publicKey, 'dead-exit', [CapabilityScope::NetObserve]);
        $clientTrust->trust($liveExitId->publicKey, 'live-exit', [CapabilityScope::NetObserve]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetInternetProxy],
            allowInternetProxy: true,
            allowedProxyPorts: [80, 443],
        );

        $exitServer = new NetworkServer(
            identity: $liveExitId,
            trustStore: $exitTrust,
            policy: $policy,
            loop: $loop,
            dialConnector: $mockPublicDialer,
            dnsResolver: $dns,
        );
        $exitAddr = $exitServer->listen('127.0.0.1:0');

        $client = new NetworkClient($clientId, $clientTrust, $loop);
        // Primary exit is unreachable -> client must transparently fail over to live-exit!
        $client->registerPeer($deadPeerId->peerId, [
            new PathCandidate(NetworkPathKind::DirectLanTcp, '127.0.0.1:1', priority: 100),
        ], priority: 200);
        $client->registerPeer($liveExitId->peerId, [
            new PathCandidate(NetworkPathKind::DirectLanTcp, $exitAddr, priority: 100),
        ], priority: 100);

        $socks = $client->startProxy(ProxyProtocol::Socks5);
        $http = $client->startProxy(ProxyProtocol::HttpConnect);

        // 1. SOCKS5 CONNECT to public.example:443 succeeds via failover exit.
        $socksReply = '';
        $timer = $loop->addTimer(6.0, static fn () => $loop->stop());
        $realConnector->connect('127.0.0.1:' . $socks->localPort)->then(
            static function (ConnectionInterface $conn) use (&$socksReply, $loop): void {
                $stage = 0;
                $conn->on('data', static function (string $chunk) use ($conn, &$stage, &$socksReply, $loop): void {
                    if ($stage === 0 && $chunk === "\x05\x00") {
                        $stage = 1;
                        $host = 'public.example';
                        $conn->write("\x05\x01\x00\x03" . chr(strlen($host)) . $host . pack('n', 443));

                        return;
                    }
                    if ($stage === 1 && strlen($chunk) >= 10 && ord($chunk[1]) === 0x00) {
                        $stage = 2;
                        $conn->write('hello-socks');

                        return;
                    }
                    if ($stage === 2) {
                        $socksReply .= $chunk;
                        if ($socksReply === 'EXIT-OK:hello-socks') {
                            $conn->close();
                            $loop->stop();
                        }
                    }
                });
                $conn->write("\x05\x01\x00");
            },
        );
        $loop->run();
        $loop->cancelTimer($timer);
        self::assertSame('EXIT-OK:hello-socks', $socksReply);
        self::assertSame($liveExitId->peerId, $client->exitPool->activePeerId());

        // 2. SOCKS5 CONNECT to metadata.internal:443 is blocked by SSRF guard (reply code 0x02) without dialing.
        $ssrfCode = null;
        $timer2 = $loop->addTimer(5.0, static fn () => $loop->stop());
        $realConnector->connect('127.0.0.1:' . $socks->localPort)->then(
            static function (ConnectionInterface $conn) use (&$ssrfCode, $loop): void {
                $stage = 0;
                $conn->on('data', static function (string $chunk) use ($conn, &$stage, &$ssrfCode, $loop): void {
                    if ($stage === 0 && $chunk === "\x05\x00") {
                        $stage = 1;
                        $host = 'metadata.internal';
                        $conn->write("\x05\x01\x00\x03" . chr(strlen($host)) . $host . pack('n', 443));

                        return;
                    }
                    if ($stage === 1 && strlen($chunk) >= 2) {
                        $ssrfCode = ord($chunk[1]);
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write("\x05\x01\x00");
            },
        );
        $loop->run();
        $loop->cancelTimer($timer2);
        self::assertSame(0x02, $ssrfCode);
        self::assertSame(0, $mockPublicDialer->privateDialAttempts);

        // 3. HTTP CONNECT to public.example:443 succeeds; metadata.internal returns 403 Forbidden.
        $httpReply = '';
        $timer3 = $loop->addTimer(5.0, static fn () => $loop->stop());
        $realConnector->connect('127.0.0.1:' . $http->localPort)->then(
            static function (ConnectionInterface $conn) use (&$httpReply, $loop): void {
                $established = false;
                $conn->on('data', static function (string $chunk) use ($conn, &$established, &$httpReply, $loop): void {
                    if (!$established) {
                        if (str_contains($chunk, '200 Connection Established')) {
                            $established = true;
                            $conn->write('hello-http');
                        }

                        return;
                    }
                    $httpReply .= $chunk;
                    if ($httpReply === 'EXIT-OK:hello-http') {
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write("CONNECT public.example:443 HTTP/1.1\r\nHost: public.example:443\r\n\r\n");
            },
        );
        $loop->run();
        $loop->cancelTimer($timer3);
        self::assertSame('EXIT-OK:hello-http', $httpReply);

        $forbiddenResp = '';
        $timer4 = $loop->addTimer(5.0, static fn () => $loop->stop());
        $realConnector->connect('127.0.0.1:' . $http->localPort)->then(
            static function (ConnectionInterface $conn) use (&$forbiddenResp, $loop): void {
                $conn->on('data', static function (string $chunk) use (&$forbiddenResp): void {
                    $forbiddenResp .= $chunk;
                });
                $conn->on('close', static fn () => $loop->stop());
                $conn->write("CONNECT metadata.internal:443 HTTP/1.1\r\nHost: metadata.internal:443\r\n\r\n");
            },
        );
        $loop->run();
        $loop->cancelTimer($timer4);
        self::assertStringContainsString('403 Forbidden', $forbiddenResp);
        self::assertSame(0, $mockPublicDialer->privateDialAttempts);

        // 4. Panic close tears down active peer sessions cleanly.
        $exitServer->panicCloseAllStreams();
        self::assertSame(0, $exitServer->activePeers());
        self::assertSame(0, $exitServer->activeStreams());

        $client->closeAll();
        $exitServer->close();
        $mockPublicServer->close();
    }

    public function testBandwidthPacingPreservesStrictFifoByteOrderAndDefersEof(): void
    {
        $loop = new StreamSelectLoop();
        // Server that sends a bursty 40 KB numbered payload larger than the 16 KB token-bucket burst and immediately closes.
        $expected = '';
        for ($i = 0; $i < 2_500; $i++) {
            $expected .= sprintf('%015d|', $i); // 2,500 * 16 = 40,000 bytes
        }

        $source = new SocketServer('127.0.0.1:0', [], $loop);
        $sourcePort = (int) parse_url((string) $source->getAddress(), PHP_URL_PORT);
        $source->on('connection', static function (ConnectionInterface $conn) use ($expected): void {
            // Write in varied chunk sizes (large then small) to verify delayed writes cannot reorder.
            $conn->write(substr($expected, 0, 24_000));
            $conn->write(substr($expected, 24_000, 1_000));
            $conn->write(substr($expected, 25_000, 14_000));
            $conn->end(substr($expected, 39_000));
        });

        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'laptop', [CapabilityScope::NetTunnelLoopback]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'host', [CapabilityScope::NetObserve]);

        // 800 kbps = 100 KB/s (burst ~25 KB), so 40 KB forces pacing delays while finishing in ~0.2s.
        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetTunnelLoopback],
            allowedTunnelPorts: [$sourcePort],
            maxProxyBitrateKbps: 800,
        );

        $server = new NetworkServer($serverId, $serverTrust, $policy, $loop);
        $addr = $server->listen('127.0.0.1:0');

        $client = new NetworkClient($clientId, $clientTrust, $loop);
        $client->registerPeer($serverId->peerId, [new PathCandidate(NetworkPathKind::DirectLanTcp, $addr)]);
        $fwd = $client->openPortForward($serverId->peerId, 0, NetworkRouteKind::Loopback, '127.0.0.1', $sourcePort);

        $received = '';
        $eofReached = false;
        $timer = $loop->addTimer(5.0, static fn () => $loop->stop());
        $connector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);
        $connector->connect('127.0.0.1:' . $fwd->localPort)->then(
            static function (ConnectionInterface $conn) use (&$received, &$eofReached, $loop): void {
                $conn->on('data', static function (string $c) use (&$received): void {
                    $received .= $c;
                });
                $conn->on('close', static function () use (&$eofReached, $loop): void {
                    $eofReached = true;
                    $loop->stop();
                });
            },
        );
        $loop->run();
        $loop->cancelTimer($timer);

        self::assertTrue($eofReached);
        self::assertSame(strlen($expected), strlen($received));
        self::assertSame($expected, $received, 'Paced writes must preserve strict FIFO byte order without truncation.');

        $client->closeAll();
        $server->close();
        $source->close();
    }

    public function testBannerFirstProtocolImmediateEofLocalHalfCloseAndDrainOneSafety(): void
    {
        $codec = new FrameCodec();
        // NetControlFrame::drainOne() leaves raw non-RM01 AND RM01-prefixed trailing bytes untouched.
        $banner = "SSH-2.0-OpenSSH_9.6\r\nEXTRA-BANNER-BYTES";
        $buf = $codec->encode(NetControlFrame::ready('ssh-route')) . $banner;
        $frame = NetControlFrame::drainOne($buf, $codec);
        self::assertNotNull($frame);
        self::assertSame(NetControlFrame::OP_READY, $frame->header['op']);
        self::assertSame($banner, $buf);

        $rm01Trailing = "RM01\x00\x00\x00\x05\x00\x00\x00\x00not-a-control-frame";
        $buf2 = $codec->encode(NetControlFrame::ready()) . $rm01Trailing;
        $frame2 = NetControlFrame::drainOne($buf2, $codec);
        self::assertNotNull($frame2);
        self::assertSame($rm01Trailing, $buf2);

        $loop = new StreamSelectLoop();
        // 1. Banner-first service that immediately sends a >12 byte banner and closes (EOF) upon accept.
        $bannerServer = new SocketServer('127.0.0.1:0', [], $loop);
        $bannerPort = (int) parse_url((string) $bannerServer->getAddress(), PHP_URL_PORT);
        $bannerServer->on('connection', static function (ConnectionInterface $conn) use ($banner): void {
            $conn->end($banner);
        });

        // 2. HTTP-like service that responds as soon as it sees the full \r\n\r\n header terminator and closes.
        $pipelinedServer = new SocketServer('127.0.0.1:0', [], $loop);
        $pipelinedPort = (int) parse_url((string) $pipelinedServer->getAddress(), PHP_URL_PORT);
        $pipelinedServer->on('connection', static function (ConnectionInterface $conn): void {
            $req = '';
            $conn->on('data', static function (string $d) use (&$req, $conn): void {
                $req .= $d;
                if (str_contains($req, "\r\n\r\n")) {
                    $conn->end('PIPELINED:' . $req);
                }
            });
        });

        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'laptop', [CapabilityScope::NetTunnelLoopback]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'host', [CapabilityScope::NetObserve]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetTunnelLoopback],
            allowedTunnelPorts: [$bannerPort, $pipelinedPort],
        );
        $server = new NetworkServer($serverId, $serverTrust, $policy, $loop);
        $addr = $server->listen('127.0.0.1:0');

        $client = new NetworkClient($clientId, $clientTrust, $loop);
        $client->registerPeer($serverId->peerId, [new PathCandidate(NetworkPathKind::DirectLanTcp, $addr)]);

        $bannerFwd = $client->openPortForward($serverId->peerId, 0, NetworkRouteKind::Loopback, '127.0.0.1', $bannerPort);
        $pipelinedFwd = $client->openPortForward($serverId->peerId, 0, NetworkRouteKind::Loopback, '127.0.0.1', $pipelinedPort);

        $connector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);

        $gotBanner = '';
        $bannerClosed = false;
        $t1 = $loop->addTimer(4.0, static fn () => $loop->stop());
        $connector->connect('127.0.0.1:' . $bannerFwd->localPort)->then(
            static function (ConnectionInterface $conn) use (&$gotBanner, &$bannerClosed, $loop): void {
                $conn->on('data', static function (string $c) use (&$gotBanner): void {
                    $gotBanner .= $c;
                });
                $conn->on('close', static function () use (&$bannerClosed, $loop): void {
                    $bannerClosed = true;
                    $loop->stop();
                });
            },
        );
        $loop->run();
        $loop->cancelTimer($t1);
        self::assertTrue($bannerClosed, 'Banner-first immediate-EOF stream must close cleanly.');
        self::assertSame($banner, $gotBanner);

        // Send early request immediately on TCP connect (before net.ready arrives) and verify clean delivery + EOF.
        $gotPipelined = '';
        $pipelinedClosed = false;
        $t2 = $loop->addTimer(4.0, static fn () => $loop->stop());
        $connector->connect('127.0.0.1:' . $pipelinedFwd->localPort)->then(
            static function (ConnectionInterface $conn) use (&$gotPipelined, &$pipelinedClosed, $loop): void {
                $conn->on('data', static function (string $c) use (&$gotPipelined): void {
                    $gotPipelined .= $c;
                });
                $conn->on('close', static function () use (&$pipelinedClosed, $loop): void {
                    $pipelinedClosed = true;
                    $loop->stop();
                });
                $conn->write("GET / HTTP/1.1\r\nHost: local\r\n\r\n");
            },
        );
        $loop->run();
        $loop->cancelTimer($t2);
        self::assertTrue($pipelinedClosed, 'Pipelined early-bytes stream must receive response and close cleanly.');
        self::assertSame("PIPELINED:GET / HTTP/1.1\r\nHost: local\r\n\r\n", $gotPipelined);

        $client->closeAll();
        $server->close();
        $bannerServer->close();
        $pipelinedServer->close();
    }

    public function testTunnelClientHandshakeTimeoutOpenTimeoutAndMissedKeepaliveTeardown(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'laptop', [CapabilityScope::NetTunnelLoopback]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'host', [CapabilityScope::NetObserve]);

        // 1. Silent TCP peer causes handshake timeout.
        $silentServer = new SocketServer('127.0.0.1:0', [], $loop);
        $silentAddr = (string) $silentServer->getAddress();

        $hsTimeoutClient = new MultiplexedTunnelClient(
            identity: $clientId,
            trustStore: $clientTrust,
            candidates: [new PathCandidate(NetworkPathKind::DirectLanTcp, $silentAddr)],
            loop: $loop,
            handshakeTimeoutSeconds: 0.12,
        );
        $hsErr = null;
        $t1 = $loop->addTimer(3.0, static fn () => $loop->stop());
        $hsTimeoutClient->connect()->then(
            null,
            static function (Throwable $e) use (&$hsErr, $loop): void {
                $hsErr = $e->getMessage();
                $loop->stop();
            },
        );
        $loop->run();
        $loop->cancelTimer($t1);
        self::assertNotNull($hsErr);
        self::assertStringContainsString('timed out', strtolower($hsErr));
        $hsTimeoutClient->close();
        $silentServer->close();

        // 2. Peer that completes AEAD handshake, then blackholes all frames -> tests openRouteStream timeout & missed-keepalive teardown.
        $codec = new FrameCodec();
        $blackholeServer = new SocketServer('127.0.0.1:0', [], $loop);
        $blackholeAddr = (string) $blackholeServer->getAddress();
        $blackholeServer->on('connection', static function (ConnectionInterface $conn) use ($serverId, $serverTrust, $codec): void {
            $buf = '';
            $hs = new SessionHandshake($serverId, $serverTrust, isServer: true);
            $authed = false;
            $conn->on('data', static function (string $chunk) use ($conn, &$buf, $hs, &$authed, $codec): void {
                if ($authed) {
                    return; // Blackhole all post-handshake keepalives and mux opens.
                }
                $buf .= $chunk;
                $frames = $codec->drain($buf);
                if ($frames !== []) {
                    $hs->complete($frames[0]->header);
                    $authed = true;
                    $conn->write($codec->encode(new Frame(['op' => 'handshake_hello', ...$hs->createHello()])));
                }
            });
        });

        $client = new MultiplexedTunnelClient(
            identity: $clientId,
            trustStore: $clientTrust,
            candidates: [new PathCandidate(NetworkPathKind::DirectLanTcp, $blackholeAddr)],
            loop: $loop,
            handshakeTimeoutSeconds: 1.0,
            openStreamTimeoutSeconds: 0.12,
            maxMissedKeepalives: 2,
            keepaliveIntervalSeconds: 0.06,
        );

        // openRouteStream times out cleanly.
        $openErr = null;
        $t2 = $loop->addTimer(3.0, static fn () => $loop->stop());
        $client->openRouteStream(NetworkRouteKind::Loopback, '127.0.0.1', 8080)->then(
            null,
            static function (Throwable $e) use (&$openErr, $loop): void {
                $openErr = $e->getMessage();
                $loop->stop();
            },
        );
        $loop->run();
        $loop->cancelTimer($t2);
        self::assertNotNull($openErr);
        self::assertStringContainsString('timed out', strtolower($openErr));

        // Waiting for missed keepalives tears down the dead link and clears activePathKind/rekeyEpoch.
        $t3 = $loop->addTimer(0.35, static fn () => $loop->stop());
        $loop->run();
        $loop->cancelTimer($t3);
        self::assertFalse($client->isReady(), 'Blackholed session must be torn down after maxMissedKeepalives.');
        self::assertNull($client->activePathKind());
        self::assertSame(0, $client->rekeyEpoch());

        $client->close();
        $blackholeServer->close();
    }

    public function testFragmentedSocks5AndHttpConnectHandshakesAndMalformedRejections(): void
    {
        $loop = new StreamSelectLoop();
        $mockServer = new SocketServer('127.0.0.1:0', [], $loop);
        $mockPort = (int) parse_url((string) $mockServer->getAddress(), PHP_URL_PORT);
        $mockServer->on('connection', static function (ConnectionInterface $conn): void {
            $conn->on('data', static function (string $d) use ($conn): void {
                $conn->write('FRAG:' . $d);
            });
        });

        $real = new Connector(['dns' => false, 'timeout' => 3.0], $loop);
        $dialer = new class($real, $mockPort) implements ConnectorInterface {
            public function __construct(
                private readonly Connector $inner,
                private readonly int $port,
            ) {
            }

            public function connect($uri): PromiseInterface
            {
                return $this->inner->connect('tcp://127.0.0.1:' . $this->port);
            }
        };

        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $sTrust = new TrustStore();
        $sTrust->trust($clientId->publicKey, 'laptop', [CapabilityScope::NetInternetProxy]);
        $cTrust = new TrustStore();
        $cTrust->trust($serverId->publicKey, 'exit', [CapabilityScope::NetObserve]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetInternetProxy],
            allowInternetProxy: true,
            allowedProxyPorts: [443],
        );
        $dns = new StaticDnsResolver(['frag.example' => ['93.184.216.34']]);
        $exit = new NetworkServer($serverId, $sTrust, $policy, $loop, $dialer, $dns);
        $addr = $exit->listen('127.0.0.1:0');

        $client = new NetworkClient($clientId, $cTrust, $loop);
        $client->registerPeer($serverId->peerId, [new PathCandidate(NetworkPathKind::DirectLanTcp, $addr)]);
        $socks = $client->startProxy(ProxyProtocol::Socks5);
        $http = $client->startProxy(ProxyProtocol::HttpConnect);

        // 1. Byte-by-byte fragmented SOCKS5 handshake succeeds.
        $socksOut = '';
        $t1 = $loop->addTimer(4.0, static fn () => $loop->stop());
        $real->connect('127.0.0.1:' . $socks->localPort)->then(
            static function (ConnectionInterface $conn) use (&$socksOut, $loop): void {
                $stage = 0;
                $conn->on('data', static function (string $chunk) use ($conn, &$stage, &$socksOut, $loop): void {
                    if ($stage === 0 && $chunk === "\x05\x00") {
                        $stage = 1;
                        $host = 'frag.example';
                        $req = "\x05\x01\x00\x03" . chr(strlen($host)) . $host . pack('n', 443);
                        for ($i = 0; $i < strlen($req); $i++) {
                            $byte = $req[$i];
                            $loop->addTimer(0.005 * ($i + 1), static fn () => $conn->write($byte));
                        }

                        return;
                    }
                    if ($stage === 1 && strlen($chunk) >= 10 && ord($chunk[1]) === 0x00) {
                        $stage = 2;
                        $conn->write('ok-s5');

                        return;
                    }
                    if ($stage === 2) {
                        $socksOut .= $chunk;
                        if ($socksOut === 'FRAG:ok-s5') {
                            $conn->close();
                            $loop->stop();
                        }
                    }
                });
                $conn->write("\x05");
                $loop->addTimer(0.01, static fn () => $conn->write("\x01"));
                $loop->addTimer(0.02, static fn () => $conn->write("\x00"));
            },
        );
        $loop->run();
        $loop->cancelTimer($t1);
        self::assertSame('FRAG:ok-s5', $socksOut);

        // 2. Malformed SOCKS5 non-zero RSV byte is rejected with 0x01.
        $badRsvCode = null;
        $t2 = $loop->addTimer(3.0, static fn () => $loop->stop());
        $real->connect('127.0.0.1:' . $socks->localPort)->then(
            static function (ConnectionInterface $conn) use (&$badRsvCode, $loop): void {
                $stage = 0;
                $conn->on('data', static function (string $chunk) use ($conn, &$stage, &$badRsvCode, $loop): void {
                    if ($stage === 0 && $chunk === "\x05\x00") {
                        $stage = 1;
                        $conn->write("\x05\x01\x99\x01\x5d\xb8\xd8\x22\x01\xbb"); // RSV=0x99 invalid

                        return;
                    }
                    if ($stage === 1 && strlen($chunk) >= 2) {
                        $badRsvCode = ord($chunk[1]);
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write("\x05\x01\x00");
            },
        );
        $loop->run();
        $loop->cancelTimer($t2);
        self::assertSame(0x01, $badRsvCode);

        // 3. Lowercase HTTP connect method is rejected with 405, and oversize headers return 431.
        $badMethodResp = '';
        $t3 = $loop->addTimer(3.0, static fn () => $loop->stop());
        $real->connect('127.0.0.1:' . $http->localPort)->then(
            static function (ConnectionInterface $conn) use (&$badMethodResp, $loop): void {
                $conn->on('data', static function (string $c) use (&$badMethodResp): void {
                    $badMethodResp .= $c;
                });
                $conn->on('close', static fn () => $loop->stop());
                $conn->write("connect frag.example:443 HTTP/1.1\r\n\r\n");
            },
        );
        $loop->run();
        $loop->cancelTimer($t3);
        self::assertStringContainsString('405 Method Not Allowed', $badMethodResp);

        $oversizeResp = '';
        $t4 = $loop->addTimer(3.0, static fn () => $loop->stop());
        $real->connect('127.0.0.1:' . $http->localPort)->then(
            static function (ConnectionInterface $conn) use (&$oversizeResp, $loop): void {
                $conn->on('data', static function (string $c) use (&$oversizeResp): void {
                    $oversizeResp .= $c;
                });
                $conn->on('close', static fn () => $loop->stop());
                $conn->write("CONNECT frag.example:443 HTTP/1.1\r\nX-Pad: " . str_repeat('A', 20_000) . "\r\n\r\n");
            },
        );
        $loop->run();
        $loop->cancelTimer($t4);
        self::assertStringContainsString('431 Request Header Fields Too Large', $oversizeResp);

        $client->closeAll();
        $exit->close();
        $mockServer->close();
    }
}
