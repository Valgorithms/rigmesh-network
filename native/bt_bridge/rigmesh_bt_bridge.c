/*
 * rigmesh_bt_bridge.c — Cross-OS C11 Bluetooth RFCOMM SPP bridge for Valgorithms/rigmesh-network.
 *
 * Bridges raw Bluetooth RFCOMM streams to loopback TCP (127.0.0.1) so ReactPHP stays
 * non-blocking on both Windows (Win32 Winsock AF_BTH + SDP WSASetService registration)
 * and Linux (BlueZ AF_BLUETOOTH / BTPROTO_RFCOMM without libbluetooth-dev).
 *
 * Modes:
 *   --self-test
 *   --listen --forward 127.0.0.1:PORT [--uuid UUID] [--channel 1..30] [--name NAME]
 *   --connect-bt AA:BB:CC:DD:EE:FF --forward 127.0.0.1:PORT [--uuid UUID] [--channel 1..30] [--token HEX]
 *
 * Public repo hygiene: never print raw Bluetooth MAC addresses in stdout or stderr.
 */

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RIGMESH_BT_DEFAULT_UUID "7a4b9c10-5e2d-4c8a-9b3f-1d6e8f0a2c41"
#define RIGMESH_BT_MIN_CHANNEL 1
#define RIGMESH_BT_MAX_CHANNEL 30
#define RIGMESH_BT_RELAY_BUF 4096
#define RIGMESH_BT_MAX_CONNS 16

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <ws2bth.h>
  #include <process.h>
  typedef SOCKET sock_t;
  #define SOCK_INVALID INVALID_SOCKET
  #define SHUT_WR_MODE SD_SEND
  static void sock_close(sock_t s) { closesocket(s); }
#else
  #include <arpa/inet.h>
  #include <errno.h>
  #include <netinet/in.h>
  #include <pthread.h>
  #include <signal.h>
  #include <sys/socket.h>
  #include <unistd.h>
  typedef int sock_t;
  #define SOCK_INVALID (-1)
  #define SHUT_WR_MODE SHUT_WR
  static void sock_close(sock_t s) { close(s); }

  /* Self-contained Linux BlueZ RFCOMM definitions (no libbluetooth-dev header required). */
  #ifndef AF_BLUETOOTH
    #define AF_BLUETOOTH 31
  #endif
  #ifndef BTPROTO_RFCOMM
    #define BTPROTO_RFCOMM 3
  #endif
  typedef struct {
      uint8_t b[6];
  } bt_bdaddr_t;

  struct bt_sockaddr_rc {
      sa_family_t rc_family;
      bt_bdaddr_t rc_bdaddr;
      uint8_t rc_channel;
  };
#endif

typedef struct {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t data4[8];
} rigmesh_uuid_t;

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_hex_byte(const char *p, uint8_t *out) {
    int hi = hex_nibble(p[0]);
    int lo = hex_nibble(p[1]);
    if (hi < 0 || lo < 0) return 0;
    *out = (uint8_t)((hi << 4) | lo);
    return 1;
}

/*
 * Parse "AA:BB:CC:DD:EE:FF" or "AA-BB-CC-DD-EE-FF" into canonical big-endian bytes[0..5]
 * (bytes[0] = 0xAA, bytes[5] = 0xFF) and 48-bit uint64_t (Win32 BTH_ADDR format).
 */
static int parse_bt_mac(const char *str, uint8_t bytes_be[6], uint64_t *bth_addr_out) {
    if (str == NULL || strlen(str) != 17) {
        return 0;
    }
    char sep = str[2];
    if (sep != ':' && sep != '-') {
        return 0;
    }
    uint64_t addr = 0;
    for (int i = 0; i < 6; i++) {
        if (i > 0 && str[i * 3 - 1] != sep) {
            return 0;
        }
        uint8_t b = 0;
        if (!parse_hex_byte(str + i * 3, &b)) {
            return 0;
        }
        bytes_be[i] = b;
        addr = (addr << 8) | (uint64_t)b;
    }
    if (bth_addr_out != NULL) {
        *bth_addr_out = addr;
    }
    return 1;
}

static int parse_uuid_str(const char *str, rigmesh_uuid_t *out) {
    if (str == NULL || out == NULL || strlen(str) != 36) {
        return 0;
    }
    if (str[8] != '-' || str[13] != '-' || str[18] != '-' || str[23] != '-') {
        return 0;
    }
    uint8_t raw[16];
    static const int offsets[16] = {0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34};
    for (int i = 0; i < 16; i++) {
        if (!parse_hex_byte(str + offsets[i], &raw[i])) {
            return 0;
        }
    }
    out->data1 = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | (uint32_t)raw[3];
    out->data2 = (uint16_t)(((uint16_t)raw[4] << 8) | (uint16_t)raw[5]);
    out->data3 = (uint16_t)(((uint16_t)raw[6] << 8) | (uint16_t)raw[7]);
    memcpy(out->data4, raw + 8, 8);
    return 1;
}

static int parse_loopback_endpoint(const char *host_port, uint16_t *port_out) {
    if (host_port == NULL || port_out == NULL) {
        return 0;
    }
    const char *colon = strrchr(host_port, ':');
    if (colon == NULL) {
        return 0;
    }
    size_t host_len = (size_t)(colon - host_port);
    if (host_len != 9 || strncmp(host_port, "127.0.0.1", 9) != 0) {
        return 0;
    }
    const char *p = colon + 1;
    if (*p == '\0') {
        return 0;
    }
    long val = 0;
    while (*p != '\0') {
        if (!isdigit((unsigned char)*p)) {
            return 0;
        }
        val = val * 10 + (*p - '0');
        if (val > 65535) {
            return 0;
        }
        p++;
    }
    if (val < 1 || val > 65535) {
        return 0;
    }
    *port_out = (uint16_t)val;
    return 1;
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

static sock_t connect_loopback_port(uint16_t port) {
    sock_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == SOCK_INVALID) {
        return SOCK_INVALID;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        sock_close(s);
        return SOCK_INVALID;
    }
    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        sock_close(s);
        return SOCK_INVALID;
    }
    return s;
}

typedef struct {
    sock_t src;
    sock_t dst;
} pump_args_t;

static void pump_one_direction(sock_t src, sock_t dst) {
    uint8_t buf[RIGMESH_BT_RELAY_BUF];
    for (;;) {
        int n = (int)recv(src, (char *)buf, (int)sizeof(buf), 0);
        if (n <= 0) {
            break;
        }
        if (send_all(dst, buf, (size_t)n) != 0) {
            break;
        }
    }
    (void)shutdown(dst, SHUT_WR_MODE);
}

#ifdef _WIN32
static unsigned __stdcall pump_thread_win(void *arg) {
    pump_args_t *p = (pump_args_t *)arg;
    pump_one_direction(p->src, p->dst);
    return 0;
}
#else
static void *pump_thread_posix(void *arg) {
    pump_args_t *p = (pump_args_t *)arg;
    pump_one_direction(p->src, p->dst);
    return NULL;
}
#endif

static void relay_bidirectional(sock_t bt_sock, sock_t tcp_sock) {
    pump_args_t a = {bt_sock, tcp_sock};
    pump_args_t b = {tcp_sock, bt_sock};

#ifdef _WIN32
    HANDLE th = (HANDLE)_beginthreadex(NULL, 0, pump_thread_win, &a, 0, NULL);
    if (th == NULL) {
        sock_close(bt_sock);
        sock_close(tcp_sock);
        return;
    }
    pump_one_direction(b.src, b.dst);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
#else
    pthread_t th;
    if (pthread_create(&th, NULL, pump_thread_posix, &a) != 0) {
        sock_close(bt_sock);
        sock_close(tcp_sock);
        return;
    }
    pump_one_direction(b.src, b.dst);
    pthread_join(th, NULL);
#endif

    sock_close(bt_sock);
    sock_close(tcp_sock);
}

typedef struct {
    sock_t bt_client;
    uint16_t forward_port;
} server_worker_args_t;

#ifdef _WIN32
static volatile LONG g_active_conns = 0;

static unsigned __stdcall server_worker_win(void *arg) {
    server_worker_args_t *w = (server_worker_args_t *)arg;
    sock_t bt_sock = w->bt_client;
    uint16_t port = w->forward_port;
    free(w);

    sock_t tcp_sock = connect_loopback_port(port);
    if (tcp_sock == SOCK_INVALID) {
        sock_close(bt_sock);
    } else {
        relay_bidirectional(bt_sock, tcp_sock);
    }
    InterlockedDecrement(&g_active_conns);
    return 0;
}
#else
static pthread_mutex_t g_conn_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_active_conns = 0;

static void *server_worker_posix(void *arg) {
    server_worker_args_t *w = (server_worker_args_t *)arg;
    sock_t bt_sock = w->bt_client;
    uint16_t port = w->forward_port;
    free(w);

    sock_t tcp_sock = connect_loopback_port(port);
    if (tcp_sock == SOCK_INVALID) {
        sock_close(bt_sock);
    } else {
        relay_bidirectional(bt_sock, tcp_sock);
    }

    pthread_mutex_lock(&g_conn_mu);
    if (g_active_conns > 0) {
        g_active_conns--;
    }
    pthread_mutex_unlock(&g_conn_mu);
    return NULL;
}
#endif

static int run_self_test(void) {
    uint8_t mac_be[6];
    uint64_t bth_addr = 0;

    if (!parse_bt_mac("AA:BB:CC:DD:EE:FF", mac_be, &bth_addr) || bth_addr != 0xAABBCCDDEEFFULL) {
        fprintf(stderr, "self-test failed: colon MAC parse\n");
        return 1;
    }
    if (!parse_bt_mac("01-23-45-67-89-ab", mac_be, &bth_addr) || bth_addr != 0x0123456789ABULL || mac_be[0] != 0x01 || mac_be[5] != 0xAB) {
        fprintf(stderr, "self-test failed: dash MAC parse\n");
        return 1;
    }
    if (parse_bt_mac("AA:BB:CC:DD:EE:GG", mac_be, &bth_addr) || parse_bt_mac("AA:BB-CC:DD:EE:FF", mac_be, &bth_addr)) {
        fprintf(stderr, "self-test failed: invalid MAC accepted\n");
        return 1;
    }

    rigmesh_uuid_t u;
    if (!parse_uuid_str(RIGMESH_BT_DEFAULT_UUID, &u) || u.data1 != 0x7A4B9C10U || u.data2 != 0x5E2DU || u.data3 != 0x4C8AU || u.data4[0] != 0x9BU || u.data4[7] != 0x41U) {
        fprintf(stderr, "self-test failed: UUID parse\n");
        return 1;
    }
    if (parse_uuid_str("not-a-valid-uuid", &u)) {
        fprintf(stderr, "self-test failed: invalid UUID accepted\n");
        return 1;
    }

    uint16_t port = 0;
    if (!parse_loopback_endpoint("127.0.0.1:45130", &port) || port != 45130) {
        fprintf(stderr, "self-test failed: loopback endpoint parse\n");
        return 1;
    }
    if (parse_loopback_endpoint("192.168.1.5:45130", &port) || parse_loopback_endpoint("0.0.0.0:45130", &port) || parse_loopback_endpoint("127.0.0.1:0", &port)) {
        fprintf(stderr, "self-test failed: non-loopback or zero port accepted\n");
        return 1;
    }

    printf("rigmesh_bt_bridge self-test OK\n");
    return 0;
}

#ifdef _WIN32
static GUID to_win_guid(const rigmesh_uuid_t *u) {
    GUID g;
    g.Data1 = (unsigned long)u->data1;
    g.Data2 = (unsigned short)u->data2;
    g.Data3 = (unsigned short)u->data3;
    memcpy(g.Data4, u->data4, 8);
    return g;
}

static int run_windows_listen(uint16_t forward_port, const rigmesh_uuid_t *uuid, const char *uuid_str, int channel, const char *service_name) {
    sock_t srv = socket(AF_BTH, SOCK_STREAM, BTHPROTO_RFCOMM);
    if (srv == SOCK_INVALID) {
        fprintf(stderr, "rigmesh_bt_bridge: socket(AF_BTH) failed (err=%d)\n", WSAGetLastError());
        return 2;
    }

    SOCKADDR_BTH addr;
    memset(&addr, 0, sizeof(addr));
    addr.addressFamily = AF_BTH;
    addr.port = (channel > 0) ? (ULONG)channel : BT_PORT_ANY;

    if (bind(srv, (SOCKADDR *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "rigmesh_bt_bridge: bind(AF_BTH) failed (err=%d)\n", WSAGetLastError());
        sock_close(srv);
        return 3;
    }

    int addr_len = (int)sizeof(addr);
    if (getsockname(srv, (SOCKADDR *)&addr, &addr_len) != 0) {
        fprintf(stderr, "rigmesh_bt_bridge: getsockname(AF_BTH) failed (err=%d)\n", WSAGetLastError());
        sock_close(srv);
        return 4;
    }

    if (listen(srv, SOMAXCONN) != 0) {
        fprintf(stderr, "rigmesh_bt_bridge: listen(AF_BTH) failed (err=%d)\n", WSAGetLastError());
        sock_close(srv);
        return 5;
    }

    GUID svc_guid = to_win_guid(uuid);
    CSADDR_INFO csa;
    memset(&csa, 0, sizeof(csa));
    csa.LocalAddr.iSockaddrLength = (INT)sizeof(SOCKADDR_BTH);
    csa.LocalAddr.lpSockaddr = (LPSOCKADDR)&addr;
    csa.iSocketType = SOCK_STREAM;
    csa.iProtocol = BTHPROTO_RFCOMM;

    char name_buf[128];
    snprintf(name_buf, sizeof(name_buf), "%s", service_name != NULL ? service_name : "Rigmesh Network RFCOMM");

    WSAQUERYSETA qs;
    memset(&qs, 0, sizeof(qs));
    qs.dwSize = sizeof(qs);
    qs.lpszServiceInstanceName = name_buf;
    qs.lpServiceClassId = &svc_guid;
    qs.dwNameSpace = NS_BTH;
    qs.dwNumberOfCsAddrs = 1;
    qs.lpcsaBuffer = &csa;

    int sdp_registered = 0;
    if (WSASetServiceA(&qs, RNRSERVICE_REGISTER, 0) == 0) {
        sdp_registered = 1;
    } else {
        fprintf(stderr, "rigmesh_bt_bridge: warning: SDP WSASetService register failed (err=%d)\n", WSAGetLastError());
    }

    printf("RIGMESH-BT-LISTEN-OK channel=%lu uuid=%s sdp=%d\n", (unsigned long)addr.port, uuid_str, sdp_registered);
    fflush(stdout);

    for (;;) {
        SOCKADDR_BTH peer;
        int peer_len = (int)sizeof(peer);
        sock_t client = accept(srv, (SOCKADDR *)&peer, &peer_len);
        if (client == SOCK_INVALID) {
            break;
        }
        LONG cur = InterlockedIncrement(&g_active_conns);
        if (cur > RIGMESH_BT_MAX_CONNS) {
            InterlockedDecrement(&g_active_conns);
            sock_close(client);
            continue;
        }
        server_worker_args_t *w = (server_worker_args_t *)malloc(sizeof(server_worker_args_t));
        if (w == NULL) {
            InterlockedDecrement(&g_active_conns);
            sock_close(client);
            continue;
        }
        w->bt_client = client;
        w->forward_port = forward_port;
        HANDLE th = (HANDLE)_beginthreadex(NULL, 0, server_worker_win, w, 0, NULL);
        if (th == NULL) {
            free(w);
            InterlockedDecrement(&g_active_conns);
            sock_close(client);
        } else {
            CloseHandle(th);
        }
    }

    if (sdp_registered) {
        (void)WSASetServiceA(&qs, RNRSERVICE_DELETE, 0);
    }
    sock_close(srv);
    return 0;
}

static int run_windows_connect(uint64_t bth_addr, const rigmesh_uuid_t *uuid, int channel, uint16_t forward_port, const char *token) {
    sock_t bt = socket(AF_BTH, SOCK_STREAM, BTHPROTO_RFCOMM);
    if (bt == SOCK_INVALID) {
        fprintf(stderr, "rigmesh_bt_bridge: socket(AF_BTH) failed (err=%d)\n", WSAGetLastError());
        return 2;
    }

    SOCKADDR_BTH addr;
    memset(&addr, 0, sizeof(addr));
    addr.addressFamily = AF_BTH;
    addr.btAddr = (BTH_ADDR)bth_addr;
    if (channel > 0) {
        addr.port = (ULONG)channel;
    } else {
        addr.serviceClassId = to_win_guid(uuid);
        addr.port = 0;
    }

    if (connect(bt, (SOCKADDR *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "rigmesh_bt_bridge: RFCOMM connect to [REDACTED_MAC] failed (err=%d)\n", WSAGetLastError());
        sock_close(bt);
        return 3;
    }

    sock_t tcp = connect_loopback_port(forward_port);
    if (tcp == SOCK_INVALID) {
        fprintf(stderr, "rigmesh_bt_bridge: failed to connect loopback forward socket\n");
        sock_close(bt);
        return 4;
    }

    if (token != NULL && token[0] != '\0') {
        char hello[256];
        int hlen = snprintf(hello, sizeof(hello), "RIGMESH-BT-V1 %s\n", token);
        if (hlen <= 0 || hlen >= (int)sizeof(hello) || send_all(tcp, (const uint8_t *)hello, (size_t)hlen) != 0) {
            sock_close(bt);
            sock_close(tcp);
            return 5;
        }
    }

    relay_bidirectional(bt, tcp);
    return 0;
}
#else
static int run_linux_listen(uint16_t forward_port, const char *uuid_str, int channel) {
    sock_t srv = socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM);
    if (srv == SOCK_INVALID) {
        fprintf(stderr, "rigmesh_bt_bridge: socket(AF_BLUETOOTH) failed: %s\n", strerror(errno));
        return 2;
    }

    struct bt_sockaddr_rc addr;
    memset(&addr, 0, sizeof(addr));
    addr.rc_family = AF_BLUETOOTH;
    addr.rc_channel = (uint8_t)(channel > 0 ? channel : 1);

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "rigmesh_bt_bridge: bind(AF_BLUETOOTH) failed: %s\n", strerror(errno));
        sock_close(srv);
        return 3;
    }

    socklen_t addr_len = sizeof(addr);
    if (getsockname(srv, (struct sockaddr *)&addr, &addr_len) != 0) {
        sock_close(srv);
        return 4;
    }

    if (listen(srv, 16) != 0) {
        fprintf(stderr, "rigmesh_bt_bridge: listen(AF_BLUETOOTH) failed: %s\n", strerror(errno));
        sock_close(srv);
        return 5;
    }

    printf("RIGMESH-BT-LISTEN-OK channel=%u uuid=%s sdp=0\n", (unsigned)addr.rc_channel, uuid_str);
    fflush(stdout);

    for (;;) {
        struct bt_sockaddr_rc peer;
        socklen_t peer_len = sizeof(peer);
        sock_t client = accept(srv, (struct sockaddr *)&peer, &peer_len);
        if (client == SOCK_INVALID) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        pthread_mutex_lock(&g_conn_mu);
        if (g_active_conns >= RIGMESH_BT_MAX_CONNS) {
            pthread_mutex_unlock(&g_conn_mu);
            sock_close(client);
            continue;
        }
        g_active_conns++;
        pthread_mutex_unlock(&g_conn_mu);

        server_worker_args_t *w = (server_worker_args_t *)malloc(sizeof(server_worker_args_t));
        if (w == NULL) {
            pthread_mutex_lock(&g_conn_mu);
            g_active_conns--;
            pthread_mutex_unlock(&g_conn_mu);
            sock_close(client);
            continue;
        }
        w->bt_client = client;
        w->forward_port = forward_port;

        pthread_t th;
        if (pthread_create(&th, NULL, server_worker_posix, w) != 0) {
            free(w);
            pthread_mutex_lock(&g_conn_mu);
            g_active_conns--;
            pthread_mutex_unlock(&g_conn_mu);
            sock_close(client);
        } else {
            pthread_detach(th);
        }
    }

    sock_close(srv);
    return 0;
}

static int run_linux_connect(const uint8_t mac_be[6], int channel, uint16_t forward_port, const char *token) {
    sock_t bt = socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM);
    if (bt == SOCK_INVALID) {
        fprintf(stderr, "rigmesh_bt_bridge: socket(AF_BLUETOOTH) failed: %s\n", strerror(errno));
        return 2;
    }

    struct bt_sockaddr_rc addr;
    memset(&addr, 0, sizeof(addr));
    addr.rc_family = AF_BLUETOOTH;
    /* BlueZ sockaddr_rc stores BD_ADDR in reverse (little-endian) byte order. */
    for (int i = 0; i < 6; i++) {
        addr.rc_bdaddr.b[i] = mac_be[5 - i];
    }
    addr.rc_channel = (uint8_t)(channel > 0 ? channel : 1);

    if (connect(bt, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "rigmesh_bt_bridge: RFCOMM connect to [REDACTED_MAC] failed: %s\n", strerror(errno));
        sock_close(bt);
        return 3;
    }

    sock_t tcp = connect_loopback_port(forward_port);
    if (tcp == SOCK_INVALID) {
        fprintf(stderr, "rigmesh_bt_bridge: failed to connect loopback forward socket\n");
        sock_close(bt);
        return 4;
    }

    if (token != NULL && token[0] != '\0') {
        char hello[256];
        int hlen = snprintf(hello, sizeof(hello), "RIGMESH-BT-V1 %s\n", token);
        if (hlen <= 0 || hlen >= (int)sizeof(hello) || send_all(tcp, (const uint8_t *)hello, (size_t)hlen) != 0) {
            sock_close(bt);
            sock_close(tcp);
            return 5;
        }
    }

    relay_bidirectional(bt, tcp);
    return 0;
}
#endif

int main(int argc, char **argv) {
    int listen_mode = 0;
    const char *connect_bt = NULL;
    const char *forward_addr = NULL;
    const char *uuid_str = RIGMESH_BT_DEFAULT_UUID;
    const char *service_name = "Rigmesh Network RFCOMM";
    const char *token = NULL;
    int channel = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            return run_self_test();
        } else if (strcmp(argv[i], "--listen") == 0) {
            listen_mode = 1;
        } else if (strcmp(argv[i], "--connect-bt") == 0 && i + 1 < argc) {
            connect_bt = argv[++i];
        } else if (strcmp(argv[i], "--forward") == 0 && i + 1 < argc) {
            forward_addr = argv[++i];
        } else if (strcmp(argv[i], "--uuid") == 0 && i + 1 < argc) {
            uuid_str = argv[++i];
        } else if (strcmp(argv[i], "--channel") == 0 && i + 1 < argc) {
            channel = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            service_name = argv[++i];
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            token = argv[++i];
        }
    }

    if ((listen_mode && connect_bt != NULL) || (!listen_mode && connect_bt == NULL)) {
        fprintf(stderr, "usage: rigmesh_bt_bridge --self-test | (--listen | --connect-bt MAC) --forward 127.0.0.1:PORT [--uuid UUID] [--channel 1..30] [--token HEX]\n");
        return 1;
    }

    if (channel != 0 && (channel < RIGMESH_BT_MIN_CHANNEL || channel > RIGMESH_BT_MAX_CHANNEL)) {
        fprintf(stderr, "rigmesh_bt_bridge: RFCOMM channel must be between %d and %d\n", RIGMESH_BT_MIN_CHANNEL, RIGMESH_BT_MAX_CHANNEL);
        return 1;
    }

    rigmesh_uuid_t uuid;
    if (!parse_uuid_str(uuid_str, &uuid)) {
        fprintf(stderr, "rigmesh_bt_bridge: invalid service UUID\n");
        return 1;
    }

    uint16_t forward_port = 0;
    if (!parse_loopback_endpoint(forward_addr, &forward_port)) {
        fprintf(stderr, "rigmesh_bt_bridge: --forward must be loopback 127.0.0.1:PORT\n");
        return 1;
    }

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return 1;
    }
#else
    signal(SIGPIPE, SIG_IGN);
#endif

    int rc = 1;
    if (listen_mode) {
#ifdef _WIN32
        rc = run_windows_listen(forward_port, &uuid, uuid_str, channel, service_name);
#else
        (void)uuid;
        (void)service_name;
        rc = run_linux_listen(forward_port, uuid_str, channel);
#endif
    } else {
        uint8_t mac_be[6];
        uint64_t bth_addr = 0;
        if (!parse_bt_mac(connect_bt, mac_be, &bth_addr)) {
            fprintf(stderr, "rigmesh_bt_bridge: invalid Bluetooth MAC address\n");
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
#ifdef _WIN32
        rc = run_windows_connect(bth_addr, &uuid, channel, forward_port, token);
#else
        (void)bth_addr;
        (void)uuid;
        rc = run_linux_connect(mac_be, channel, forward_port, token);
#endif
    }

#ifdef _WIN32
    WSACleanup();
#endif
    return rc;
}
