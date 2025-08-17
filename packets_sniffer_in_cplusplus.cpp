#include <pcap.h>
#include <iostream>
#include <iomanip>
#include <fstream>
#include <csignal>
#include <ctime>
#include <sstream>
#include <string>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>

using namespace std;

struct Args {
    string iface;
    string filter;
    int count = 0;
    int payload = 0;
    string csv;
    string pcap;
    bool no_color = false;
};

Args args;
pcap_t *handle = nullptr;
ofstream csv_file;
pcap_dumper_t *pcap_dumper = nullptr;
int captured_count = 0;

// ANSI color codes
namespace C {
    const string RESET = "\033[0m";
    const string DIM = "\033[2m";
    const string BOLD = "\033[1m";
    const string GREEN = "\033[32m";
    const string CYAN = "\033[36m";
    const string YELLOW = "\033[33m";
    const string MAGENTA = "\033[35m";
    const string RED = "\033[31m";
}

// timestamp helper
string now_str() {
    time_t t = time(nullptr);
    char buf[64];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", localtime(&t));
    return string(buf);
}

// payload to hex
string payload_preview(const u_char *data, int len, int max_bytes) {
    if (max_bytes <= 0) return "";
    int show_len = min(len, max_bytes);
    stringstream ss;
    for (int i = 0; i < show_len; i++)
        ss << hex << setw(2) << setfill('0') << (int)data[i];
    return ss.str();
}

// packet handler
void packet_handler(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes) {
    captured_count++;
    string ts = now_str();
    string proto = "OTHER";
    string src, dst;
    int sport = 0, dport = 0;
    int length = h->len;

    const struct ip *ip_hdr = nullptr;
    const struct ip6_hdr *ip6_hdr = nullptr;

    // Ethernet header = 14 bytes
    u_short ether_type = ntohs(*(u_short *)(bytes + 12));

    if (ether_type == 0x0800) { // IPv4
        ip_hdr = (struct ip *)(bytes + 14);
        src = inet_ntoa(ip_hdr->ip_src);
        dst = inet_ntoa(ip_hdr->ip_dst);
        if (ip_hdr->ip_p == IPPROTO_TCP) {
            proto = "TCP";
            const struct tcphdr *tcp = (struct tcphdr *)((u_char *)ip_hdr + ip_hdr->ip_hl * 4);
            sport = ntohs(tcp->source);
            dport = ntohs(tcp->dest);
        } else if (ip_hdr->ip_p == IPPROTO_UDP) {
            proto = "UDP";
            const struct udphdr *udp = (struct udphdr *)((u_char *)ip_hdr + ip_hdr->ip_hl * 4);
            sport = ntohs(udp->source);
            dport = ntohs(udp->dest);
        } else if (ip_hdr->ip_p == IPPROTO_ICMP) {
            proto = "ICMP";
        }
    } else if (ether_type == 0x86DD) { // IPv6
        ip6_hdr = (struct ip6_hdr *)(bytes + 14);
        char buf[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &ip6_hdr->ip6_src, buf, sizeof(buf));
        src = buf;
        inet_ntop(AF_INET6, &ip6_hdr->ip6_dst, buf, sizeof(buf));
        dst = buf;
        if (ip6_hdr->ip6_nxt == IPPROTO_TCP) proto = "TCP6";
        else if (ip6_hdr->ip6_nxt == IPPROTO_UDP) proto = "UDP6";
        else proto = "IPv6";
    }

    // payload
    string payload_hex = "";
    if (args.payload > 0) {
        int hdr_len = 14 + (ip_hdr ? ip_hdr->ip_hl * 4 : 40); // guess
        if (length > hdr_len)
            payload_hex = payload_preview(bytes + hdr_len, length - hdr_len, args.payload);
    }

    // print
    string line;
    if (!args.no_color) {
        string color = C::DIM;
        if (proto.find("TCP") != string::npos) color = C::GREEN;
        else if (proto.find("UDP") != string::npos) color = C::CYAN;
        else if (proto == "ICMP") color = C::YELLOW;
        else if (proto.find("IPv6") != string::npos) color = C::MAGENTA;

        line = C::DIM + ts + C::RESET + " " +
               C::BOLD + args.iface + C::RESET + " " +
               src + " " + C::DIM + "->" + C::RESET + " " + dst + " " +
               color + proto + C::RESET + " ";
        if (sport && dport) line += to_string(sport) + ":" + to_string(dport) + " ";
        line += C::DIM + "len=" + to_string(length) + C::RESET;
        if (!payload_hex.empty()) line += " " + C::DIM + "payload=" + payload_hex + C::RESET;
    } else {
        line = ts + " " + args.iface + " " + src + " -> " + dst + " " + proto;
        if (sport && dport) line += " " + to_string(sport) + ":" + to_string(dport);
        line += " len=" + to_string(length);
        if (!payload_hex.empty()) line += " payload=" + payload_hex;
    }

    cout << line << endl;

    // CSV
    if (csv_file.is_open()) {
        csv_file << ts << "," << args.iface << "," << src << "," << dst << ","
                 << proto << "," << sport << "," << dport << "," << length << ","
                 << payload_hex << "\n";
    }

    // PCAP
    if (pcap_dumper) {
        pcap_dump((u_char *)pcap_dumper, h, bytes);
    }

    if (args.count > 0 && captured_count >= args.count) {
        pcap_breakloop(handle);
    }
}

void cleanup() {
    if (pcap_dumper) {
        pcap_dump_close(pcap_dumper);
        cout << "[*] Saved PCAP to " << args.pcap << endl;
    }
    if (csv_file.is_open()) csv_file.close();
    if (handle) pcap_close(handle);
    cout << "[*] Capture stopped. Stay ethical: only sniff traffic on networks you own or have permission to test." << endl;
}

void sigint_handler(int) {
    pcap_breakloop(handle);
}

int main(int argc, char *argv[]) {
    // Minimal arg parsing (simplify, can extend)
    for (int i = 1; i < argc; i++) {
        string a = argv[i];
        if (a == "-i" && i + 1 < argc) args.iface = argv[++i];
        else if (a == "-f" && i + 1 < argc) args.filter = argv[++i];
        else if (a == "-c" && i + 1 < argc) args.count = stoi(argv[++i]);
        else if (a == "-p" && i + 1 < argc) args.payload = stoi(argv[++i]);
        else if (a == "-o" && i + 1 < argc) args.csv = argv[++i];
        else if (a == "-w" && i + 1 < argc) args.pcap = argv[++i];
        else if (a == "--no-color") args.no_color = true;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    handle = pcap_open_live(args.iface.empty() ? pcap_lookupdev(errbuf) : args.iface.c_str(),
                            BUFSIZ, 1, 1000, errbuf);
    if (!handle) {
        cerr << "[!] Failed to open device: " << errbuf << endl;
        return 1;
    }

    if (!args.filter.empty()) {
        struct bpf_program fp;
        if (pcap_compile(handle, &fp, args.filter.c_str(), 0, PCAP_NETMASK_UNKNOWN) == -1) {
            cerr << "[!] Couldn't parse filter " << args.filter << ": " << pcap_geterr(handle) << endl;
            return 1;
        }
        if (pcap_setfilter(handle, &fp) == -1) {
            cerr << "[!] Couldn't install filter " << args.filter << ": " << pcap_geterr(handle) << endl;
            return 1;
        }
    }

    if (!args.csv.empty()) {
        bool exists = ifstream(args.csv).good();
        csv_file.open(args.csv, ios::app);
        if (!exists) {
            csv_file << "timestamp,iface,src,dst,proto,sport,dport,length,payload_hex\n";
        }
    }

    if (!args.pcap.empty()) {
        pcap_dumper = pcap_dump_open(handle, args.pcap.c_str());
        if (!pcap_dumper) {
            cerr << "[!] Couldn't open PCAP file: " << pcap_geterr(handle) << endl;
        }
    }

    signal(SIGINT, sigint_handler);

    cout << "[*] Starting capture" << endl;
    cout << "    Interface: " << args.iface << endl;
    if (!args.filter.empty()) cout << "    BPF filter: " << args.filter << endl;
    if (args.count) cout << "    Packet count: " << args.count << endl;
    if (args.payload) cout << "    Payload preview: first " << args.payload << " bytes (hex)" << endl;
    if (!args.csv.empty()) cout << "    CSV: " << args.csv << endl;
    if (!args.pcap.empty()) cout << "    PCAP: " << args.pcap << endl;
    cout << "    Press Ctrl+C to stop.\n" << endl;

    pcap_loop(handle, args.count ? args.count : -1, packet_handler, nullptr);

    cleanup();
    return 0;
}
