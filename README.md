# rigmesh-network

Scoped multiplexed AEAD tunnels, allowlisted LAN-peripheral forwarding, adaptive exit-node egress proxies (`SOCKS5` and `HTTP CONNECT`), and public-network failover for [rigmesh](https://github.com/Valgorithms/rigmesh).

## Features

- **Default-closed `SharePolicy` enforcement:** Every route requires explicit host scopes (`NetTunnelLoopback`, `NetLanForward`, `NetInternetProxy`, `NetVpnExit`) and explicit allowlists. Time-boxed guests are blocked from all network scopes.
- **Adaptive traffic encryption (`TrafficProfile`):**
  - Negotiates `aegis-256`, `aes-256-gcm` (AES-NI), or `xchacha20-poly1305` via downgrade-resistant `RIGMESH-HS-V2` handshakes.
  - Supports authenticated length-bucketed AEAD padding, forward-secret session rekeying, MTU-safe chunking on cellular/metered links, and optional **TLS 1.3 outer transport wrapping** for public Wi-Fi and strict firewalls.
- **Robust multi-path & multi-exit failover:**
  - Direct-first path ladder (`direct_lan_tcp` → `direct_wan_udp` → `direct_wan_tcp` → `tls_tcp` → `blind_relay_tcp` → `blind_relay_tls`).
  - `ExitNodePool` with EWMA RTT tracking, failure circuit breaker, cooldown hysteresis, and battery/metered awareness.
- **SSRF & DNS-rebinding defense (`TargetAuthorizer` + `IpRangeMatcher`):**
  - Resolves DNS once on the exit peer, rejects any response containing loopback, RFC 1918, CGNAT, link-local/metadata, ULA, NAT64, or IPv4-mapped IPv6 private addresses, and dials the validated IP literal directly.
- **Zero-driver cross-OS loopback proxies:** `Socks5ProxyServer` and `HttpConnectProxyServer` strictly bind `127.0.0.1` and multiplex streams over a single authenticated AEAD session via `StreamMultiplexer`.

## License

MIT — see [LICENSE](LICENSE).
