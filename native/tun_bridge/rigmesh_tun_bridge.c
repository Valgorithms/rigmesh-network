/*
 * rigmesh_tun_bridge.c — Cross-OS C11 L3 TUN bridge for Valgorithms/rigmesh-network.
 *
 * Bridges an OS TUN device (/dev/net/tun on Linux, dynamically-loaded wintun.dll on Windows)
 * to a Rigmesh PHP node over an authenticated loopback TCP socket (127.0.0.1) using
 * [uint16 BE length || raw IP packet] frames after sending "RIGMESH-TUN-V1 <token>\n".
 *
 * Run with `--self-test` for offline framing, MTU, and header validation (no admin/root needed).
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RIGMESH_TUN_MIN_MTU 576
#define RIGMESH_TUN_DEFAULT_MTU 1420
#define RIGMESH_TUN_MAX_MTU 9000

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  typedef SOCKET sock_t;
  #define SOCK_INVALID INVALID_SOCKET
  static void sock_close(sock_t s) { closesocket(s); }
#else
  #include <arpa/inet.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <net/if.h>
  #include <netinet/in.h>
  #include <sys/ioctl.h>
  #include <sys/select.h>
  #include <sys/socket.h>
  #include <unistd.h>
  #ifdef __linux__
    #include <linux/if_tun.h>
  #endif
  typedef int sock_t;
  #define SOCK_INVALID (-1)
  static void sock_close(sock_t s) { close(s); }
#endif

static int encode_packet_frame(const uint8_t *pkt, size_t pkt_len, size_t max_mtu, uint8_t *out, size_t out_cap) {
    if (pkt == NULL || out == NULL || pkt_len == 0 || pkt_len > max_mtu || max_mtu > RIGMESH_TUN_MAX_MTU) {
        return -1;
    }
    if (out_cap < pkt_len + 2) {
        return -1;
    }
    out[0] = (uint8_t)((pkt_len >> 8) & 0xFF);
    out[1] = (uint8_t)(pkt_len & 0xFF);
    memcpy(out + 2, pkt, pkt_len);
    return (int)(pkt_len + 2);
}

static int validate_ip_packet_header(const uint8_t *pkt, size_t len) {
    if (pkt == NULL || len < 20) {
        return 0;
    }
    uint8_t version = (uint8_t)((pkt[0] >> 4) & 0x0F);
    if (version == 4) {
        size_t ihl = (size_t)(pkt[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > len) {
            return 0;
        }
        size_t total_len = ((size_t)pkt[2] << 8) | (size_t)pkt[3];
        if (total_len < ihl || total_len > len) {
            return 0;
        }
        return 1;
    }
    if (version == 6) {
        if (len < 40) {
            return 0;
        }
        size_t payload_len = ((size_t)pkt[4] << 8) | (size_t)pkt[5];
        if (40 + payload_len > len) {
            return 0;
        }
        return 1;
    }
    return 0;
}

static int send_all(sock_t s, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = (int)send(s, (const char *)(buf + off), (int)(len - off), 0);
        if (n <= 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int recv_all(sock_t s, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = (int)recv(s, (char *)(buf + off), (int)(len - off), 0);
        if (n <= 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static sock_t connect_loopback(const char *host_port) {
    const char *colon = strrchr(host_port, ':');
    if (colon == NULL) {
        return SOCK_INVALID;
    }
    char host[64];
    size_t host_len = (size_t)(colon - host_port);
    if (host_len == 0 || host_len >= sizeof(host)) {
        return SOCK_INVALID;
    }
    memcpy(host, host_port, host_len);
    host[host_len] = '\0';
    if (strcmp(host, "127.0.0.1") != 0) {
        fprintf(stderr, "rigmesh_tun_bridge: refusing non-loopback control endpoint\n");
        return SOCK_INVALID;
    }
    int port = atoi(colon + 1);
    if (port < 1 || port > 65535) {
        return SOCK_INVALID;
    }

    sock_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == SOCK_INVALID) {
        return SOCK_INVALID;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        sock_close(s);
        return SOCK_INVALID;
    }
    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        sock_close(s);
        return SOCK_INVALID;
    }
    return s;
}

static int run_self_test(void) {
    /* Valid 20-byte IPv4 header */
    uint8_t v4[20];
    memset(v4, 0, sizeof(v4));
    v4[0] = 0x45;
    v4[2] = 0;
    v4[3] = 20;
    if (!validate_ip_packet_header(v4, sizeof(v4))) {
        fprintf(stderr, "self-test failed: valid IPv4 rejected\n");
        return 1;
    }

    /* Valid 40-byte IPv6 header */
    uint8_t v6[40];
    memset(v6, 0, sizeof(v6));
    v6[0] = 0x60;
    if (!validate_ip_packet_header(v6, sizeof(v6))) {
        fprintf(stderr, "self-test failed: valid IPv6 rejected\n");
        return 1;
    }

    /* Invalid truncated packet */
    if (validate_ip_packet_header(v4, 10)) {
        fprintf(stderr, "self-test failed: truncated packet accepted\n");
        return 1;
    }

    /* Frame encoding round-trip */
    uint8_t frame[64];
    int n = encode_packet_frame(v4, sizeof(v4), RIGMESH_TUN_DEFAULT_MTU, frame, sizeof(frame));
    if (n != 22 || frame[0] != 0 || frame[1] != 20 || memcmp(frame + 2, v4, sizeof(v4)) != 0) {
        fprintf(stderr, "self-test failed: frame encoding mismatch\n");
        return 1;
    }

    /* Reject oversized packet */
    if (encode_packet_frame(v4, 20, 19, frame, sizeof(frame)) != -1) {
        fprintf(stderr, "self-test failed: oversized frame accepted\n");
        return 1;
    }

    printf("rigmesh_tun_bridge self-test OK\n");
    return 0;
}

#ifdef _WIN32
typedef void *WINTUN_ADAPTER_HANDLE;
typedef void *WINTUN_SESSION_HANDLE;
typedef WINTUN_ADAPTER_HANDLE (WINAPI *PFN_WintunCreateAdapter)(LPCWSTR, LPCWSTR, const GUID *);
typedef WINTUN_SESSION_HANDLE (WINAPI *PFN_WintunStartSession)(WINTUN_ADAPTER_HANDLE, DWORD);
typedef BYTE *(WINAPI *PFN_WintunReceivePacket)(WINTUN_SESSION_HANDLE, DWORD *);
typedef VOID (WINAPI *PFN_WintunReleaseReceivePacket)(WINTUN_SESSION_HANDLE, const BYTE *);
typedef BYTE *(WINAPI *PFN_WintunAllocateSendPacket)(WINTUN_SESSION_HANDLE, DWORD);
typedef VOID (WINAPI *PFN_WintunSendPacket)(WINTUN_SESSION_HANDLE, const BYTE *);
typedef VOID (WINAPI *PFN_WintunEndSession)(WINTUN_SESSION_HANDLE);
typedef VOID (WINAPI *PFN_WintunCloseAdapter)(WINTUN_ADAPTER_HANDLE);

static int run_windows_wintun(const char *iface, int mtu, sock_t ctrl) {
    HMODULE mod = LoadLibraryW(L"wintun.dll");
    if (mod == NULL) {
        fprintf(stderr, "rigmesh_tun_bridge: wintun.dll not found on system path (install Wintun driver to enable Windows L3 VPN)\n");
        return 2;
    }
    PFN_WintunCreateAdapter fn_create = (PFN_WintunCreateAdapter)(void *)GetProcAddress(mod, "WintunCreateAdapter");
    PFN_WintunStartSession fn_start = (PFN_WintunStartSession)(void *)GetProcAddress(mod, "WintunStartSession");
    PFN_WintunReceivePacket fn_recv = (PFN_WintunReceivePacket)(void *)GetProcAddress(mod, "WintunReceivePacket");
    PFN_WintunReleaseReceivePacket fn_rel = (PFN_WintunReleaseReceivePacket)(void *)GetProcAddress(mod, "WintunReleaseReceivePacket");
    PFN_WintunAllocateSendPacket fn_alloc = (PFN_WintunAllocateSendPacket)(void *)GetProcAddress(mod, "WintunAllocateSendPacket");
    PFN_WintunSendPacket fn_send = (PFN_WintunSendPacket)(void *)GetProcAddress(mod, "WintunSendPacket");
    PFN_WintunEndSession fn_end = (PFN_WintunEndSession)(void *)GetProcAddress(mod, "WintunEndSession");
    PFN_WintunCloseAdapter fn_close = (PFN_WintunCloseAdapter)(void *)GetProcAddress(mod, "WintunCloseAdapter");

    if (!fn_create || !fn_start || !fn_recv || !fn_rel || !fn_alloc || !fn_send || !fn_end || !fn_close) {
        fprintf(stderr, "rigmesh_tun_bridge: wintun.dll is missing required exports\n");
        FreeLibrary(mod);
        return 3;
    }

    WCHAR wiface[128];
    MultiByteToWideChar(CP_UTF8, 0, iface, -1, wiface, 128);
    WINTUN_ADAPTER_HANDLE adapter = fn_create(wiface, L"Rigmesh", NULL);
    if (adapter == NULL) {
        fprintf(stderr, "rigmesh_tun_bridge: WintunCreateAdapter failed (Administrator privileges required)\n");
        FreeLibrary(mod);
        return 4;
    }
    WINTUN_SESSION_HANDLE session = fn_start(adapter, 0x400000);
    if (session == NULL) {
        fprintf(stderr, "rigmesh_tun_bridge: WintunStartSession failed\n");
        fn_close(adapter);
        FreeLibrary(mod);
        return 5;
    }

    uint8_t frame_buf[RIGMESH_TUN_MAX_MTU + 2];
    for (;;) {
        int got_tun_pkt = 0;
        DWORD pkt_size = 0;
        BYTE *pkt = fn_recv(session, &pkt_size);
        if (pkt != NULL) {
            got_tun_pkt = 1;
            if (pkt_size > 0 && pkt_size <= (DWORD)mtu && validate_ip_packet_header(pkt, pkt_size)) {
                int flen = encode_packet_frame(pkt, pkt_size, (size_t)mtu, frame_buf, sizeof(frame_buf));
                if (flen > 0 && send_all(ctrl, frame_buf, (size_t)flen) != 0) {
                    fn_rel(session, pkt);
                    break;
                }
            }
            fn_rel(session, pkt);
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ctrl, &rfds);
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = got_tun_pkt ? 0 : 1000;
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel < 0) {
            break;
        }
        if (sel > 0 && FD_ISSET(ctrl, &rfds)) {
            uint8_t hdr[2];
            if (recv_all(ctrl, hdr, 2) != 0) {
                break;
            }
            size_t len = ((size_t)hdr[0] << 8) | (size_t)hdr[1];
            if (len == 0 || len > (size_t)mtu) {
                break;
            }
            if (recv_all(ctrl, frame_buf, len) != 0) {
                break;
            }
            if (validate_ip_packet_header(frame_buf, len)) {
                BYTE *out_pkt = fn_alloc(session, (DWORD)len);
                if (out_pkt != NULL) {
                    memcpy(out_pkt, frame_buf, len);
                    fn_send(session, out_pkt);
                }
            }
        }
    }

    fn_end(session);
    fn_close(adapter);
    FreeLibrary(mod);
    return 0;
}
#endif

#ifdef __linux__
static int run_linux_tun(const char *iface, int mtu, sock_t ctrl) {
    int tun_fd = open("/dev/net/tun", O_RDWR);
    if (tun_fd < 0) {
        fprintf(stderr, "rigmesh_tun_bridge: failed to open /dev/net/tun (CAP_NET_ADMIN required): %s\n", strerror(errno));
        return 2;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    if (ioctl(tun_fd, TUNSETIFF, (void *)&ifr) < 0) {
        fprintf(stderr, "rigmesh_tun_bridge: ioctl(TUNSETIFF) failed (CAP_NET_ADMIN required): %s\n", strerror(errno));
        close(tun_fd);
        return 3;
    }

    uint8_t pkt_buf[RIGMESH_TUN_MAX_MTU];
    uint8_t frame_buf[RIGMESH_TUN_MAX_MTU + 2];
    int max_fd = (tun_fd > ctrl ? tun_fd : ctrl) + 1;

    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(tun_fd, &rfds);
        FD_SET(ctrl, &rfds);
        int rc = select(max_fd, &rfds, NULL, NULL, NULL);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (FD_ISSET(tun_fd, &rfds)) {
            ssize_t n = read(tun_fd, pkt_buf, (size_t)mtu);
            if (n <= 0) {
                break;
            }
            if (validate_ip_packet_header(pkt_buf, (size_t)n)) {
                int flen = encode_packet_frame(pkt_buf, (size_t)n, (size_t)mtu, frame_buf, sizeof(frame_buf));
                if (flen > 0 && send_all(ctrl, frame_buf, (size_t)flen) != 0) {
                    break;
                }
            }
        }
        if (FD_ISSET(ctrl, &rfds)) {
            uint8_t hdr[2];
            if (recv_all(ctrl, hdr, 2) != 0) {
                break;
            }
            size_t len = ((size_t)hdr[0] << 8) | (size_t)hdr[1];
            if (len == 0 || len > (size_t)mtu) {
                break;
            }
            if (recv_all(ctrl, pkt_buf, len) != 0) {
                break;
            }
            if (validate_ip_packet_header(pkt_buf, len)) {
                if (write(tun_fd, pkt_buf, len) < 0) {
                    break;
                }
            }
        }
    }

    close(tun_fd);
    return 0;
}
#endif

int main(int argc, char **argv) {
    const char *iface = "rigmesh0";
    const char *connect_addr = NULL;
    const char *token = NULL;
    int mtu = RIGMESH_TUN_DEFAULT_MTU;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            return run_self_test();
        } else if (strcmp(argv[i], "--iface") == 0 && i + 1 < argc) {
            iface = argv[++i];
        } else if (strcmp(argv[i], "--mtu") == 0 && i + 1 < argc) {
            mtu = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--connect") == 0 && i + 1 < argc) {
            connect_addr = argv[++i];
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            token = argv[++i];
        }
    }

    if (mtu < RIGMESH_TUN_MIN_MTU || mtu > RIGMESH_TUN_MAX_MTU) {
        fprintf(stderr, "rigmesh_tun_bridge: MTU must be between %d and %d\n", RIGMESH_TUN_MIN_MTU, RIGMESH_TUN_MAX_MTU);
        return 1;
    }
    if (connect_addr == NULL || token == NULL || strlen(token) == 0) {
        fprintf(stderr, "usage: rigmesh_tun_bridge --self-test | --iface NAME --mtu N --connect 127.0.0.1:PORT --token HEX\n");
        return 1;
    }

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return 1;
    }
#endif

    sock_t ctrl = connect_loopback(connect_addr);
    if (ctrl == SOCK_INVALID) {
        fprintf(stderr, "rigmesh_tun_bridge: failed to connect to loopback control socket\n");
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    char hello[256];
    int hlen = snprintf(hello, sizeof(hello), "RIGMESH-TUN-V1 %s\n", token);
    if (hlen <= 0 || hlen >= (int)sizeof(hello) || send_all(ctrl, (const uint8_t *)hello, (size_t)hlen) != 0) {
        sock_close(ctrl);
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    int rc = 1;
#ifdef _WIN32
    rc = run_windows_wintun(iface, mtu, ctrl);
#elif defined(__linux__)
    rc = run_linux_tun(iface, mtu, ctrl);
#else
    fprintf(stderr, "rigmesh_tun_bridge: platform TUN backend not implemented\n");
    (void)iface;
#endif

    sock_close(ctrl);
#ifdef _WIN32
    WSACleanup();
#endif
    return rc;
}
