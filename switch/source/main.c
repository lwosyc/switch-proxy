#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <switch.h>

#define INNER_HEAP_SIZE 0x20000
#define BEACON_PORT     45777
#define DEFAULT_PORT    10809
#define BEACON_TIMEOUT_MS 12000ULL

u32 __nx_applet_type = AppletType_None;
u32 __nx_fs_num_sessions = 1;
u32 __nx_fsdev_direntry_cache_size = 1;

static char fake_heap[INNER_HEAP_SIZE];
static bool g_fs_mounted = false;

void __libnx_initheap(void) {
    extern char* fake_heap_start;
    extern char* fake_heap_end;
    fake_heap_start = fake_heap;
    fake_heap_end   = fake_heap + INNER_HEAP_SIZE;
}

void __appInit(void) {
    Result rc = smInitialize();
    if (R_FAILED(rc)) fatalThrow(rc);

    if (R_SUCCEEDED(setsysInitialize())) {
        SetSysFirmwareVersion fw;
        if (R_SUCCEEDED(setsysGetFirmwareVersion(&fw))) {
            hosversionSet(MAKEHOSVERSION(fw.major, fw.minor, fw.micro));
        }
        setsysExit();
    }

    if (R_SUCCEEDED(fsInitialize())) {
        if (R_SUCCEEDED(fsdevMountSdmc())) {
            g_fs_mounted = true;
        }
    }
}

void __appExit(void) {
    socketExit();
    if (g_fs_mounted) {
        fsdevUnmountAll();
        g_fs_mounted = false;
    }
    fsExit();
    smExit();
}

static u64 now_ms(void) {
    return armTicksToNs(armGetSystemTick()) / 1000000ULL;
}

static void write_status(const char* line) {
    if (!g_fs_mounted) return;
    mkdir("sdmc:/config", 0777);
    mkdir("sdmc:/config/sys-switchproxy", 0777);
    FILE* f = fopen("sdmc:/config/sys-switchproxy/status.txt", "w");
    if (f) {
        fprintf(f, "%s\n", line);
        fclose(f);
    }
}

static bool is_wifi_connected(void) {
    if (R_FAILED(nifmInitialize(NifmServiceType_User))) {
        return false;
    }
    NifmInternetConnectionType ctype = (NifmInternetConnectionType)0;
    u32 strength = 0;
    NifmInternetConnectionStatus cstatus = (NifmInternetConnectionStatus)0;
    Result rc = nifmGetInternetConnectionStatus(&ctype, &strength, &cstatus);
    nifmExit();
    return R_SUCCEEDED(rc) && cstatus == NifmInternetConnectionStatus_Connected;
}

static bool apply_proxy(bool enable, const char* ip, u16 port) {
    Result rc = nifmInitialize(NifmServiceType_Admin);
    if (R_FAILED(rc)) {
        char buf[64];
        snprintf(buf, sizeof(buf), "ERR nifm:a init 0x%x", rc);
        write_status(buf);
        return false;
    }

    NifmNetworkProfileData prof;
    memset(&prof, 0, sizeof(prof));
    rc = nifmGetCurrentNetworkProfile(&prof);
    if (R_FAILED(rc)) {
        nifmExit();
        char buf[64];
        snprintf(buf, sizeof(buf), "ERR GetProfile 0x%x", rc);
        write_status(buf);
        return false;
    }

    NifmProxySetting* ps = &prof.ip_setting_data.proxy_setting;
    bool already_matches = enable
        ? (ps->enabled == 1 && ps->port == port && strncmp(ps->server, ip, sizeof(ps->server)) == 0)
        : (ps->enabled == 0);

    if (already_matches) {
        nifmExit();
        return true;
    }

    if (enable) {
        ps->enabled = 1;
        ps->port = port;
        memset(ps->server, 0, sizeof(ps->server));
        strncpy(ps->server, ip, sizeof(ps->server) - 1);
        ps->auto_auth_enabled = 0;
    } else {
        ps->enabled = 0;
    }

    Uuid out_uuid;
    memset(&out_uuid, 0, sizeof(out_uuid));
    rc = nifmSetNetworkProfile(&prof, &out_uuid);
    nifmExit();

    if (R_FAILED(rc)) {
        char buf[64];
        snprintf(buf, sizeof(buf), "ERR SetProfile 0x%x", rc);
        write_status(buf);
        return false;
    }

    if (enable) {
        char buf[160];
        snprintf(buf, sizeof(buf), "ON %s:%u", ip, port);
        write_status(buf);
    } else {
        write_status("OFF");
    }
    return true;
}

static bool check_stale_proxy_on_boot(void) {
    if (R_FAILED(nifmInitialize(NifmServiceType_Admin))) return false;
    NifmNetworkProfileData prof;
    memset(&prof, 0, sizeof(prof));
    Result rc = nifmGetCurrentNetworkProfile(&prof);
    nifmExit();
    if (R_FAILED(rc)) return false;
    const NifmProxySetting* ps = &prof.ip_setting_data.proxy_setting;
    return (ps->enabled == 1 && ps->port == DEFAULT_PORT);
}

static int open_udp_listener(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(BEACON_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool ensure_socket_init(void) {
    static const SocketInitConfig sock_cfg = {
        .tcp_tx_buf_size     = 0x800,
        .tcp_rx_buf_size     = 0x800,
        .tcp_tx_buf_max_size = 0,
        .tcp_rx_buf_max_size = 0,
        .udp_tx_buf_size     = 0x2400,
        .udp_rx_buf_size     = 0xA500,
        .sb_efficiency       = 1,
        .num_bsd_sessions    = 1,
        .bsd_service_type    = BsdServiceType_Auto,
    };
    Result rc = socketInitialize(&sock_cfg);
    return R_SUCCEEDED(rc) || rc == MAKERESULT(Module_Libnx, LibnxError_AlreadyInitialized);
}

int main(int argc, char* argv[]) {
    (void)argc;
    (void)argv;

    write_status("BOOT");

    while (!ensure_socket_init()) {
        svcSleepThread(2000000000ULL);
    }

    int sock = -1;
    bool managed_active = false;
    bool boot_checked = false;
    char cur_ip[64] = {0};
    u16 cur_port = 0;
    u64 last_beacon_ms = 0;

    while (appletMainLoop()) {
        if (!is_wifi_connected()) {
            if (sock >= 0) {
                close(sock);
                sock = -1;
            }
            svcSleepThread(2000000000ULL);
            continue;
        }

        if (!boot_checked) {
            boot_checked = true;
            if (check_stale_proxy_on_boot()) {
                managed_active = true;
                last_beacon_ms = now_ms();
            }
        }

        if (sock < 0) {
            sock = open_udp_listener();
            if (sock < 0) {
                svcSleepThread(2000000000ULL);
                continue;
            }
        }

        struct pollfd pfd;
        pfd.fd = sock;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, 2000);
        if (pr < 0) {
            close(sock);
            sock = -1;
            svcSleepThread(1000000000ULL);
            continue;
        }

        if (pr > 0 && (pfd.revents & POLLIN)) {
            char buf[160];
            struct sockaddr_in sender;
            socklen_t slen = sizeof(sender);
            ssize_t n = recvfrom(sock, buf, sizeof(buf) - 1, 0,
                                 (struct sockaddr*)&sender, &slen);
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    close(sock);
                    sock = -1;
                }
                continue;
            }
            buf[n] = '\0';

            if (strncmp(buf, "SWPROXY1 ON ", 12) == 0) {
                char ip_str[64] = {0};
                unsigned int port_u = 0;
                if (sscanf(buf + 12, "%63s %u", ip_str, &port_u) == 2 &&
                    port_u > 0 && port_u <= 65535) {
                    struct in_addr parsed;
                    if (inet_pton(AF_INET, ip_str, &parsed) == 1 &&
                        parsed.s_addr == sender.sin_addr.s_addr) {
                        u16 port = (u16)port_u;
                        last_beacon_ms = now_ms();
                        if (!managed_active || cur_port != port || strcmp(cur_ip, ip_str) != 0) {
                            if (apply_proxy(true, ip_str, port)) {
                                managed_active = true;
                                strncpy(cur_ip, ip_str, sizeof(cur_ip) - 1);
                                cur_ip[sizeof(cur_ip) - 1] = '\0';
                                cur_port = port;
                            }
                        }
                        static const char ack[] = "SWPROXY1 ACK";
                        sendto(sock, ack, sizeof(ack) - 1, 0,
                               (struct sockaddr*)&sender, slen);
                    }
                }
            } else if (strncmp(buf, "SWPROXY1 OFF", 12) == 0) {
                if (managed_active) {
                    apply_proxy(false, "", 0);
                    managed_active = false;
                    cur_ip[0] = '\0';
                    cur_port = 0;
                }
            }
        }

        if (managed_active && (now_ms() - last_beacon_ms > BEACON_TIMEOUT_MS)) {
            apply_proxy(false, "", 0);
            managed_active = false;
            cur_ip[0] = '\0';
            cur_port = 0;
        }
    }

    if (sock >= 0) close(sock);
    return 0;
}
