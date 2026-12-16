// Live packet capture that summarises traffic per source IP over a fixed window
// and prints one CSV row per source. Output feeds src/detect.py.
//
// Linux only, needs root (raw AF_PACKET socket).
//   make -C capture && sudo ./capture/sniffer eth0 5 | python src/detect.py
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <linux/if_packet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <poll.h>
#include <unistd.h>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <unordered_map>

struct Stats {
    unsigned long packets = 0, bytes = 0, syn = 0;
    std::set<unsigned short> dst_ports;
    std::set<unsigned int> dst_ips;
};

static volatile sig_atomic_t running = 1;
static void on_sigint(int) { running = 0; }

static void flush(std::unordered_map<unsigned int, Stats>& table, double secs) {
    for (auto& [ip, s] : table) {
        char addr[INET_ADDRSTRLEN];
        in_addr a{ip};
        inet_ntop(AF_INET, &a, addr, sizeof addr);
        double avg = s.packets ? (double)s.bytes / s.packets : 0.0;
        double syn_ratio = s.packets ? (double)s.syn / s.packets : 0.0;
        // Column order must match src/features.py: FEATURES.
        printf("%s,%lu,%lu,%.2f,%lu,%.4f,%zu,%zu,%.2f\n", addr, s.packets, s.bytes,
               avg, s.syn, syn_ratio, s.dst_ports.size(), s.dst_ips.size(),
               s.packets / secs);
    }
    fflush(stdout);
    table.clear();
}

int main(int argc, char** argv) {
    const char* iface = argc > 1 ? argv[1] : "eth0";
    int window = argc > 2 ? atoi(argv[2]) : 5;
    int max_windows = argc > 3 ? atoi(argv[3]) : 0;  // 0 = run until Ctrl-C
    if (window <= 0) { fprintf(stderr, "window must be > 0\n"); return 1; }

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { perror("socket (need root?)"); return 1; }
    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = if_nametoindex(iface);
    if (!sll.sll_ifindex) { fprintf(stderr, "unknown interface %s\n", iface); return 1; }
    if (bind(fd, (sockaddr*)&sll, sizeof sll) < 0) { perror("bind"); return 1; }

    // A bigger receive buffer stops bursts (e.g. a fast port scan) from being dropped.
    int rcvbuf = 8 * 1024 * 1024;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof rcvbuf) < 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    signal(SIGINT, on_sigint);

    // On the loopback interface every packet is delivered twice (once outgoing,
    // once incoming), so outgoing copies are skipped there to avoid double counting.
    ifreq ifr{};
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    bool loopback = ioctl(fd, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_LOOPBACK);

    printf("src_ip,packets,bytes,avg_pkt_size,syn_count,syn_ratio,unique_dst_ports,unique_dst_ips,pkts_per_sec\n");
    std::unordered_map<unsigned int, Stats> table;
    unsigned char buf[65536];
    auto start = std::chrono::steady_clock::now();
    int done = 0;

    while (running) {
        pollfd p{fd, POLLIN, 0};
        if (poll(&p, 1, 200) > 0) {
            sockaddr_ll from{};
            socklen_t fromlen = sizeof from;
            ssize_t n = recvfrom(fd, buf, sizeof buf, 0, (sockaddr*)&from, &fromlen);
            bool duplicate = loopback && from.sll_pkttype == PACKET_OUTGOING;
            if (!duplicate && n >= (ssize_t)(sizeof(ether_header) + sizeof(iphdr))) {
                auto* eth = (ether_header*)buf;
                if (ntohs(eth->ether_type) == ETH_P_IP) {
                    auto* ip = (iphdr*)(buf + sizeof(ether_header));
                    Stats& s = table[ip->saddr];
                    s.packets++;
                    s.bytes += n;
                    s.dst_ips.insert(ip->daddr);
                    size_t ihl = ip->ihl * 4;
                    unsigned char* l4 = buf + sizeof(ether_header) + ihl;
                    if (ip->protocol == IPPROTO_TCP && n >= (ssize_t)(sizeof(ether_header) + ihl + sizeof(tcphdr))) {
                        auto* t = (tcphdr*)l4;
                        s.dst_ports.insert(ntohs(t->dest));
                        if (t->syn && !t->ack) s.syn++;
                    } else if (ip->protocol == IPPROTO_UDP && n >= (ssize_t)(sizeof(ether_header) + ihl + sizeof(udphdr))) {
                        s.dst_ports.insert(ntohs(((udphdr*)l4)->dest));
                    }
                }
            }
        }
        double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        if (el >= window) {
            flush(table, el);
            start = std::chrono::steady_clock::now();
            if (max_windows && ++done >= max_windows) break;
        }
    }
    // Report kernel-side drops so it is clear when the capture missed packets.
    tpacket_stats st{};
    socklen_t stlen = sizeof st;
    if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &st, &stlen) == 0)
        fprintf(stderr, "captured %u packets, kernel dropped %u\n", st.tp_packets, st.tp_drops);
    close(fd);
    return 0;
}
