#import <Cocoa/Cocoa.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

struct Config {
    uint16_t listen_port = 10809;
    std::string upstream_host = "127.0.0.1";
    uint16_t upstream_port = 10809;
    uint16_t beacon_port = 45777;
};

struct LanIface {
    std::string name;
    unsigned int if_index = 0;
    std::string ip;
    std::string broadcast;
    bool valid() const { return !ip.empty() && if_index != 0; }
};

std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

Config load_config() {
    Config cfg;
    const char* home = std::getenv("HOME");
    if (!home) return cfg;
    std::ifstream in(std::string(home) + "/.config/switch-proxy/config");
    if (!in.is_open()) return cfg;
    std::string line;
    while (std::getline(in, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = trim(line.substr(0, eq));
        std::string v = trim(line.substr(eq + 1));
        if (k == "listen_port") {
            long p = std::strtol(v.c_str(), nullptr, 10);
            if (p > 0 && p <= 65535) cfg.listen_port = static_cast<uint16_t>(p);
        } else if (k == "upstream_host" && !v.empty()) {
            cfg.upstream_host = v;
        } else if (k == "upstream_port") {
            long p = std::strtol(v.c_str(), nullptr, 10);
            if (p > 0 && p <= 65535) cfg.upstream_port = static_cast<uint16_t>(p);
        } else if (k == "beacon_port") {
            long p = std::strtol(v.c_str(), nullptr, 10);
            if (p > 0 && p <= 65535) cfg.beacon_port = static_cast<uint16_t>(p);
        }
    }
    return cfg;
}

bool starts_with(const char* s, const char* prefix) {
    return std::strncmp(s, prefix, std::strlen(prefix)) == 0;
}

LanIface detect_lan_iface() {
    struct ifaddrs* ifa_list = nullptr;
    if (getifaddrs(&ifa_list) != 0 || !ifa_list) return {};

    LanIface best;
    int best_score = -1;

    for (struct ifaddrs* ifa = ifa_list; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        unsigned int flags = ifa->ifa_flags;
        if ((flags & IFF_UP) == 0 || (flags & IFF_RUNNING) == 0) continue;
        if ((flags & IFF_LOOPBACK) != 0) continue;

        const char* name = ifa->ifa_name ? ifa->ifa_name : "";
        if (starts_with(name, "utun") || starts_with(name, "awdl") ||
            starts_with(name, "llw") || starts_with(name, "bridge") ||
            starts_with(name, "gif") || starts_with(name, "stf")) {
            continue;
        }

        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_addr);
        char ip_buf[INET_ADDRSTRLEN] = {};
        if (!inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf))) continue;
        if (starts_with(ip_buf, "198.18.") || starts_with(ip_buf, "169.254.") ||
            starts_with(ip_buf, "127.")) {
            continue;
        }

        int score = 1;
        if (std::strcmp(name, "en0") == 0) score = 100;
        else if (std::strcmp(name, "en1") == 0) score = 80;
        else if (starts_with(name, "en")) score = 50;

        if (score > best_score) {
            best_score = score;
            best.name = name;
            best.if_index = if_nametoindex(name);
            best.ip = ip_buf;

            uint32_t ip_n = sin->sin_addr.s_addr;
            uint32_t mask_n = htonl(0xFFFFFF00u);
            if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET) {
                mask_n = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_netmask)->sin_addr.s_addr;
            }
            struct in_addr bcast_addr {};
            bcast_addr.s_addr = (ip_n & mask_n) | (~mask_n);
            char bbuf[INET_ADDRSTRLEN] = {};
            if (inet_ntop(AF_INET, &bcast_addr, bbuf, sizeof(bbuf))) {
                best.broadcast = bbuf;
            } else {
                best.broadcast = "255.255.255.255";
            }
        }
    }

    freeifaddrs(ifa_list);
    return best;
}

class ProxyCore {
public:
    explicit ProxyCore(Config cfg) : cfg_(std::move(cfg)) {
        lan_ = detect_lan_iface();
    }

    ~ProxyCore() {
        stop();
    }

    void start() {
        if (running_.load(std::memory_order_acquire)) return;

        LanIface lan = detect_lan_iface();
        {
            std::lock_guard<std::mutex> lk(mu_);
            lan_ = lan;
            last_error_.clear();
        }
        if (!lan.valid()) {
            std::lock_guard<std::mutex> lk(mu_);
            last_error_ = "Нет активного LAN/Wi-Fi IP";
            return;
        }

        int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (lfd < 0) {
            set_error("socket(): " + std::string(std::strerror(errno)));
            return;
        }
        int yes = 1;
        ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(cfg_.listen_port);
        if (::inet_pton(AF_INET, lan.ip.c_str(), &addr.sin_addr) != 1) {
            ::close(lfd);
            set_error("Неверный LAN IP: " + lan.ip);
            return;
        }
        if (::bind(lfd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
            int err = errno;
            ::close(lfd);
            set_error("Не удалось открыть " + lan.ip + ":" + std::to_string(cfg_.listen_port) +
                      " (" + std::strerror(err) + ")");
            return;
        }
        if (::listen(lfd, 64) != 0) {
            int err = errno;
            ::close(lfd);
            set_error("listen(): " + std::string(std::strerror(err)));
            return;
        }
        int fl = ::fcntl(lfd, F_GETFL, 0);
        if (fl >= 0) ::fcntl(lfd, F_SETFL, fl | O_NONBLOCK);

        listen_fd_.store(lfd, std::memory_order_release);
        running_.store(true, std::memory_order_release);

        accept_thread_ = std::thread([this, lfd]() { accept_loop(lfd); });
        beacon_thread_ = std::thread([this]() { beacon_loop(); });
    }

    void stop() {
        bool was_running = running_.exchange(false, std::memory_order_acq_rel);
        int lfd = listen_fd_.exchange(-1, std::memory_order_acq_rel);
        if (lfd >= 0) {
            ::shutdown(lfd, SHUT_RDWR);
            ::close(lfd);
        }
        if (accept_thread_.joinable()) accept_thread_.join();
        if (beacon_thread_.joinable()) beacon_thread_.join();
        if (was_running) {
            send_off_burst();
        }
    }

    void refresh_ip() {
        bool was_running = running_.load(std::memory_order_acquire);
        if (was_running) {
            stop();
            start();
        } else {
            LanIface lan = detect_lan_iface();
            std::lock_guard<std::mutex> lk(mu_);
            lan_ = lan;
            last_error_.clear();
        }
    }

    struct Snapshot {
        bool running = false;
        std::string lan_ip;
        uint16_t listen_port = 10809;
        size_t active_conns = 0;
        uint64_t bytes_forwarded = 0;
        std::string last_error;
        bool switch_connected = false;
        std::string switch_ip;
    };

    Snapshot snapshot() const {
        Snapshot s;
        s.running = running_.load(std::memory_order_acquire);
        s.listen_port = cfg_.listen_port;
        s.active_conns = active_conns_.load(std::memory_order_relaxed);
        s.bytes_forwarded = bytes_forwarded_.load(std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(mu_);
        s.lan_ip = lan_.ip;
        s.last_error = last_error_;
        if (!last_switch_ip_.empty()) {
            auto age = std::chrono::steady_clock::now() - last_switch_ack_;
            if (age < std::chrono::seconds(8)) {
                s.switch_connected = true;
                s.switch_ip = last_switch_ip_;
            }
        }
        return s;
    }

private:
    void set_error(const std::string& msg) {
        std::lock_guard<std::mutex> lk(mu_);
        last_error_ = msg;
    }

    static int connect_upstream(const std::string& host, uint16_t port) {
        int ufd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (ufd < 0) return -1;

        int fl = ::fcntl(ufd, F_GETFL, 0);
        if (fl >= 0) ::fcntl(ufd, F_SETFL, fl | O_NONBLOCK);

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(port);
        if (::inet_pton(AF_INET, host.c_str(), &dst.sin_addr) != 1) {
            ::close(ufd);
            return -1;
        }

        int rc = ::connect(ufd, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        if (rc != 0 && errno != EINPROGRESS) {
            ::close(ufd);
            return -1;
        }
        if (rc != 0) {
            pollfd pfd{ufd, POLLOUT, 0};
            if (::poll(&pfd, 1, 5000) <= 0) {
                ::close(ufd);
                return -1;
            }
            int so_err = 0;
            socklen_t len = sizeof(so_err);
            if (::getsockopt(ufd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0 || so_err != 0) {
                ::close(ufd);
                return -1;
            }
        }
        if (fl >= 0) ::fcntl(ufd, F_SETFL, fl);
        int nodelay = 1;
        ::setsockopt(ufd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
        return ufd;
    }

    static void copy_loop(int src_fd, int dst_fd, std::atomic<uint64_t>* counter) {
        char buf[32768];
        while (true) {
            ssize_t n = ::recv(src_fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            ssize_t sent = 0;
            while (sent < n) {
                ssize_t w = ::send(dst_fd, buf + sent, static_cast<size_t>(n - sent), 0);
                if (w <= 0) {
                    ::shutdown(dst_fd, SHUT_RDWR);
                    ::shutdown(src_fd, SHUT_RDWR);
                    return;
                }
                sent += w;
            }
            counter->fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
        }
        ::shutdown(dst_fd, SHUT_WR);
    }

    void handle_client(int cfd) {
        active_conns_.fetch_add(1, std::memory_order_relaxed);
        int nodelay = 1;
        ::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

        int ufd = connect_upstream(cfg_.upstream_host, cfg_.upstream_port);
        if (ufd >= 0) {
            std::thread t_up([cfd, ufd, this]() { copy_loop(cfd, ufd, &bytes_forwarded_); });
            copy_loop(ufd, cfd, &bytes_forwarded_);
            if (t_up.joinable()) t_up.join();
            ::close(ufd);
        }
        ::close(cfd);
        active_conns_.fetch_sub(1, std::memory_order_relaxed);
    }

    void accept_loop(int lfd) {
        while (running_.load(std::memory_order_acquire)) {
            pollfd pfd{lfd, POLLIN, 0};
            int pr = ::poll(&pfd, 1, 200);
            if (pr <= 0) continue;
            while (running_.load(std::memory_order_acquire)) {
                int cfd = ::accept(lfd, nullptr, nullptr);
                if (cfd < 0) break;
                int fl = ::fcntl(cfd, F_GETFL, 0);
                if (fl >= 0) ::fcntl(cfd, F_SETFL, fl & ~O_NONBLOCK);
                std::thread([this, cfd]() { handle_client(cfd); }).detach();
            }
        }
    }

    static int open_beacon_udp(const LanIface& lan) {
        int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (ufd < 0) return -1;
        int yes = 1;
        ::setsockopt(ufd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes));
        ::setsockopt(ufd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        if (lan.if_index != 0) {
            unsigned int idx = lan.if_index;
            ::setsockopt(ufd, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx));
        }
        sockaddr_in bind_addr{};
        bind_addr.sin_family = AF_INET;
        bind_addr.sin_port = 0;
        if (::inet_pton(AF_INET, lan.ip.c_str(), &bind_addr.sin_addr) == 1) {
            ::bind(ufd, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr));
        }
        return ufd;
    }

    void send_udp_payload(int ufd, const LanIface& lan, const char* msg, size_t len) const {
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(cfg_.beacon_port);
        if (!lan.broadcast.empty() &&
            ::inet_pton(AF_INET, lan.broadcast.c_str(), &dst.sin_addr) == 1) {
            ::sendto(ufd, msg, len, 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        }
        if (lan.broadcast != "255.255.255.255") {
            dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);
            ::sendto(ufd, msg, len, 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        }
    }

    void send_off_burst() const {
        LanIface lan;
        {
            std::lock_guard<std::mutex> lk(mu_);
            lan = lan_;
        }
        if (!lan.valid()) return;
        int ufd = open_beacon_udp(lan);
        if (ufd < 0) return;
        static constexpr char kOff[] = "SWPROXY1 OFF";
        for (int i = 0; i < 3; ++i) {
            send_udp_payload(ufd, lan, kOff, sizeof(kOff) - 1);
            if (i < 2) std::this_thread::sleep_for(std::chrono::milliseconds(40));
        }
        ::close(ufd);
    }

    void beacon_loop() {
        LanIface lan;
        {
            std::lock_guard<std::mutex> lk(mu_);
            lan = lan_;
        }
        int ufd = open_beacon_udp(lan);
        auto last_iface_check = std::chrono::steady_clock::now();

        while (running_.load(std::memory_order_acquire)) {
            auto now = std::chrono::steady_clock::now();
            if (now - last_iface_check >= std::chrono::seconds(10)) {
                last_iface_check = now;
                LanIface cur = detect_lan_iface();
                if (cur.valid() && (cur.ip != lan.ip || cur.if_index != lan.if_index)) {
                    lan = cur;
                    {
                        std::lock_guard<std::mutex> lk(mu_);
                        lan_ = cur;
                    }
                    if (ufd >= 0) ::close(ufd);
                    ufd = open_beacon_udp(lan);
                }
            }

            if (ufd < 0) {
                ufd = open_beacon_udp(lan);
            }

            if (ufd >= 0 && lan.valid()) {
                char msg[128];
                int mlen = std::snprintf(msg, sizeof(msg), "SWPROXY1 ON %s %u",
                                         lan.ip.c_str(), cfg_.listen_port);
                if (mlen > 0) {
                    send_udp_payload(ufd, lan, msg, static_cast<size_t>(mlen));
                }
            }

            // Wait up to 2000ms in 200ms slices while listening for SWPROXY1 ACK
            for (int i = 0; i < 10 && running_.load(std::memory_order_acquire); ++i) {
                if (ufd < 0) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(200));
                    continue;
                }
                pollfd pfd{ufd, POLLIN, 0};
                int pr = ::poll(&pfd, 1, 200);
                if (pr > 0 && (pfd.revents & POLLIN)) {
                    char rbuf[128];
                    sockaddr_in peer{};
                    socklen_t plen = sizeof(peer);
                    ssize_t r = ::recvfrom(ufd, rbuf, sizeof(rbuf) - 1, 0,
                                           reinterpret_cast<sockaddr*>(&peer), &plen);
                    if (r > 0) {
                        rbuf[r] = '\0';
                        if (std::strncmp(rbuf, "SWPROXY1 ACK", 12) == 0) {
                            char pbuf[INET_ADDRSTRLEN] = {};
                            if (inet_ntop(AF_INET, &peer.sin_addr, pbuf, sizeof(pbuf))) {
                                std::lock_guard<std::mutex> lk(mu_);
                                last_switch_ip_ = pbuf;
                                last_switch_ack_ = std::chrono::steady_clock::now();
                            }
                        }
                    }
                }
            }
        }

        if (ufd >= 0) ::close(ufd);
    }

    Config cfg_;
    mutable std::mutex mu_;
    LanIface lan_;
    std::string last_error_;
    std::string last_switch_ip_;
    std::chrono::steady_clock::time_point last_switch_ack_{};

    std::atomic<bool> running_{false};
    std::atomic<int> listen_fd_{-1};
    std::atomic<size_t> active_conns_{0};
    std::atomic<uint64_t> bytes_forwarded_{0};
    std::thread accept_thread_;
    std::thread beacon_thread_;
};

std::string launch_agent_path() {
    const char* home = std::getenv("HOME");
    return std::string(home ? home : "") + "/Library/LaunchAgents/local.kai.switchproxy.plist";
}

bool is_autostart_enabled() {
    return ::access(launch_agent_path().c_str(), F_OK) == 0;
}

void set_autostart(bool enable) {
    std::string p = launch_agent_path();
    if (!enable) {
        ::unlink(p.c_str());
        return;
    }
    NSString* dir = [NSString stringWithUTF8String:p.c_str()].stringByDeletingLastPathComponent;
    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];
    std::string exe = "/Applications/SwitchProxy.app/Contents/MacOS/SwitchProxy";
    char self_buf[4096];
    uint32_t sz = sizeof(self_buf);
    if ([[NSBundle mainBundle].bundlePath hasSuffix:@".app"]) {
        std::string bundle_exe = std::string([NSBundle mainBundle].executablePath.UTF8String);
        if (bundle_exe.rfind("/Applications/", 0) == 0) exe = bundle_exe;
    }
    (void)self_buf;
    (void)sz;
    std::ofstream out(p, std::ios::trunc);
    out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        << "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        << "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        << "<plist version=\"1.0\">\n<dict>\n"
        << "    <key>Label</key><string>local.kai.switchproxy</string>\n"
        << "    <key>ProgramArguments</key><array><string>" << exe << "</string></array>\n"
        << "    <key>RunAtLoad</key><true/>\n"
        << "</dict>\n</plist>\n";
}

ProxyCore* g_core_for_signal = nullptr;

void handle_signal(int) {
    if (g_core_for_signal) {
        g_core_for_signal->stop();
    }
    std::_Exit(0);
}

} // namespace

@interface AppDelegate : NSObject <NSApplicationDelegate, NSMenuDelegate>
@property (nonatomic, strong) NSStatusItem* statusItem;
@property (nonatomic, strong) NSMenu* menu;
@property (nonatomic, strong) NSMenuItem* statusLine;
@property (nonatomic, strong) NSMenuItem* switchLine;
@property (nonatomic, strong) NSMenuItem* statsLine;
@property (nonatomic, strong) NSMenuItem* errorLine;
@property (nonatomic, strong) NSMenuItem* toggleItem;
@property (nonatomic, strong) NSMenuItem* addressCopyItem;
@property (nonatomic, strong) NSMenuItem* refreshItem;
@property (nonatomic, strong) NSMenuItem* autostartItem;
@property (nonatomic, strong) NSMenuItem* langMenuItem;
@property (nonatomic, strong) NSMenuItem* langRuItem;
@property (nonatomic, strong) NSMenuItem* langEnItem;
@property (nonatomic, strong) NSMenuItem* quitItem;
@property (nonatomic, assign) BOOL isRu;
@property (nonatomic, assign) ProxyCore* core;
@end

@implementation AppDelegate

- (instancetype)initWithCore:(ProxyCore*)core {
    self = [super init];
    if (self) {
        _core = core;
        NSString* saved = [[NSUserDefaults standardUserDefaults] stringForKey:@"language"];
        if ([saved isEqualToString:@"ru"]) {
            _isRu = YES;
        } else if ([saved isEqualToString:@"en"]) {
            _isRu = NO;
        } else {
            NSString* pref = [NSLocale preferredLanguages].firstObject;
            _isRu = [pref hasPrefix:@"ru"];
        }
    }
    return self;
}

- (NSString*)trRu:(NSString*)ru en:(NSString*)en {
    return self.isRu ? ru : en;
}

- (void)applyStaticMenuTitles {
    self.addressCopyItem.title = [self trRu:@"Копировать адрес (IP:порт)" en:@"Copy Address (IP:port)"];
    self.refreshItem.title = [self trRu:@"Обновить LAN IP" en:@"Refresh LAN IP"];
    self.autostartItem.title = [self trRu:@"Автозапуск при входе" en:@"Launch at Login"];
    self.langMenuItem.title = [self trRu:@"Язык / Language" en:@"Language / Язык"];
    self.langRuItem.state = self.isRu ? NSControlStateValueOn : NSControlStateValueOff;
    self.langEnItem.state = self.isRu ? NSControlStateValueOff : NSControlStateValueOn;
    self.quitItem.title = [self trRu:@"Выход" en:@"Quit"];
}

- (void)applicationDidFinishLaunching:(NSNotification*)notification {
    (void)notification;
    self.core->start();

    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    if (self.statusItem.button) {
        NSImage* img = [NSImage imageWithSystemSymbolName:@"network"
                                 accessibilityDescription:@"SwitchProxy"];
        if (img) {
            [img setTemplate:YES];
            self.statusItem.button.image = img;
            self.statusItem.button.imagePosition = NSImageLeft;
        }
    }

    self.menu = [[NSMenu alloc] initWithTitle:@"SwitchProxy"];
    self.menu.delegate = self;
    self.menu.autoenablesItems = NO;

    self.statusLine = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
    self.statusLine.enabled = NO;
    self.switchLine = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
    self.switchLine.enabled = NO;
    self.statsLine = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
    self.statsLine.enabled = NO;
    self.errorLine = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
    self.errorLine.enabled = NO;
    self.errorLine.hidden = YES;

    self.toggleItem = [[NSMenuItem alloc] initWithTitle:@""
                                                 action:@selector(toggleProxy:)
                                          keyEquivalent:@""];
    self.toggleItem.target = self;

    self.addressCopyItem = [[NSMenuItem alloc] initWithTitle:@""
                                               action:@selector(copyAddress:)
                                        keyEquivalent:@"c"];
    self.addressCopyItem.target = self;

    self.refreshItem = [[NSMenuItem alloc] initWithTitle:@""
                                                  action:@selector(refreshIP:)
                                           keyEquivalent:@"r"];
    self.refreshItem.target = self;

    self.autostartItem = [[NSMenuItem alloc] initWithTitle:@""
                                                    action:@selector(toggleAutostart:)
                                             keyEquivalent:@""];
    self.autostartItem.target = self;

    self.langMenuItem = [[NSMenuItem alloc] initWithTitle:@"Язык / Language" action:nil keyEquivalent:@""];
    NSMenu* langSubmenu = [[NSMenu alloc] initWithTitle:@"Language"];
    self.langRuItem = [[NSMenuItem alloc] initWithTitle:@"Русский" action:@selector(selectRussian:) keyEquivalent:@""];
    self.langRuItem.target = self;
    self.langEnItem = [[NSMenuItem alloc] initWithTitle:@"English" action:@selector(selectEnglish:) keyEquivalent:@""];
    self.langEnItem.target = self;
    [langSubmenu addItem:self.langRuItem];
    [langSubmenu addItem:self.langEnItem];
    self.langMenuItem.submenu = langSubmenu;

    self.quitItem = [[NSMenuItem alloc] initWithTitle:@""
                                               action:@selector(quitApp:)
                                        keyEquivalent:@"q"];
    self.quitItem.target = self;

    [self.menu addItem:self.statusLine];
    [self.menu addItem:self.switchLine];
    [self.menu addItem:self.statsLine];
    [self.menu addItem:self.errorLine];
    [self.menu addItem:[NSMenuItem separatorItem]];
    [self.menu addItem:self.toggleItem];
    [self.menu addItem:self.addressCopyItem];
    [self.menu addItem:self.refreshItem];
    [self.menu addItem:self.autostartItem];
    [self.menu addItem:self.langMenuItem];
    [self.menu addItem:[NSMenuItem separatorItem]];
    [self.menu addItem:self.quitItem];

    [self applyStaticMenuTitles];
    self.statusItem.menu = self.menu;
    [self refreshStatusIndicator];
}

- (void)refreshStatusIndicator {
    ProxyCore::Snapshot s = self.core->snapshot();
    if (self.statusItem.button) {
        if (self.statusItem.button.image) {
            self.statusItem.button.title = s.running ? @"●" : @"";
        } else {
            self.statusItem.button.title = s.running ? @"SP●" : @"SP";
        }
    }
}

- (void)menuWillOpen:(NSMenu*)menu {
    (void)menu;
    [self applyStaticMenuTitles];
    ProxyCore::Snapshot s = self.core->snapshot();

    if (s.running) {
        self.statusLine.title = [NSString stringWithFormat:@"%@  (%s:%u)",
                                 [self trRu:@"Прокси: ВКЛ" en:@"Proxy: ON"],
                                 s.lan_ip.c_str(), s.listen_port];
        self.toggleItem.title = [self trRu:@"Выключить прокси" en:@"Disable Proxy"];
    } else {
        self.statusLine.title = [self trRu:@"Прокси: ВЫКЛ" en:@"Proxy: OFF"];
        self.toggleItem.title = [self trRu:@"Включить прокси" en:@"Enable Proxy"];
    }

    if (s.running && s.switch_connected) {
        self.switchLine.title = [NSString stringWithFormat:@"%@ (%s)",
                                 [self trRu:@"Switch: подключён" en:@"Switch: connected"],
                                 s.switch_ip.c_str()];
    } else if (s.running) {
        self.switchLine.title = [self trRu:@"Switch: ожидание маячка..." en:@"Switch: waiting for beacon..."];
    } else {
        self.switchLine.title = [self trRu:@"Switch: неактивен" en:@"Switch: inactive"];
    }

    double mb = static_cast<double>(s.bytes_forwarded) / (1024.0 * 1024.0);
    self.statsLine.title = [NSString stringWithFormat:[self trRu:@"Соединений: %zu  |  Трафик: %.2f МБ"
                                                              en:@"Connections: %zu  |  Traffic: %.2f MB"],
                            s.active_conns, mb];

    if (!s.last_error.empty()) {
        self.errorLine.title = [NSString stringWithFormat:@"%@: %s",
                                [self trRu:@"Ошибка" en:@"Error"], s.last_error.c_str()];
        self.errorLine.hidden = NO;
    } else {
        self.errorLine.hidden = YES;
    }

    self.autostartItem.state = is_autostart_enabled() ? NSControlStateValueOn : NSControlStateValueOff;
    [self refreshStatusIndicator];
}

- (void)selectRussian:(id)sender {
    (void)sender;
    self.isRu = YES;
    [[NSUserDefaults standardUserDefaults] setObject:@"ru" forKey:@"language"];
    [self applyStaticMenuTitles];
}

- (void)selectEnglish:(id)sender {
    (void)sender;
    self.isRu = NO;
    [[NSUserDefaults standardUserDefaults] setObject:@"en" forKey:@"language"];
    [self applyStaticMenuTitles];
}

- (void)toggleProxy:(id)sender {
    (void)sender;
    if (self.core->snapshot().running) {
        self.core->stop();
    } else {
        self.core->start();
    }
    [self refreshStatusIndicator];
}

- (void)copyAddress:(id)sender {
    (void)sender;
    ProxyCore::Snapshot s = self.core->snapshot();
    if (s.lan_ip.empty()) return;
    NSString* addr = [NSString stringWithFormat:@"%s:%u", s.lan_ip.c_str(), s.listen_port];
    NSPasteboard* pb = [NSPasteboard generalPasteboard];
    [pb clearContents];
    [pb setString:addr forType:NSPasteboardTypeString];
}

- (void)refreshIP:(id)sender {
    (void)sender;
    self.core->refresh_ip();
    [self refreshStatusIndicator];
}

- (void)toggleAutostart:(id)sender {
    (void)sender;
    set_autostart(!is_autostart_enabled());
}

- (void)quitApp:(id)sender {
    (void)sender;
    self.core->stop();
    [NSApp terminate:nil];
}

- (void)applicationWillTerminate:(NSNotification*)notification {
    (void)notification;
    self.core->stop();
}

@end

int main(int argc, const char* argv[]) {
    (void)argc;
    (void)argv;
    std::signal(SIGPIPE, SIG_IGN);

    Config cfg = load_config();
    ProxyCore core(cfg);
    g_core_for_signal = &core;
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    @autoreleasepool {
        NSApplication* app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        AppDelegate* delegate = [[AppDelegate alloc] initWithCore:&core];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
