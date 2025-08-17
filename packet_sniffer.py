
import argparse
import csv
import os
import sys
from datetime import datetime

try:
    from scapy.all import sniff, conf, Raw
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
except Exception as e:
    print("[!] Scapy is not installed or failed to import. Run: pip install scapy")
    sys.exit(1)

# Optional color via ANSI
class C:
    RESET = "\033[0m"
    DIM = "\033[2m"
    BOLD = "\033[1m"
    GREEN = "\033[32m"
    CYAN = "\033[36m"
    YELLOW = "\033[33m"
    MAGENTA = "\033[35m"
    RED = "\033[31m"

def is_root() -> bool:
    # On Windows getuid doesn't exist; root not required there for scapy's sniff with npcap
    return hasattr(os, "geteuid") and os.geteuid() == 0

def parse_args():
    p = argparse.ArgumentParser(
        description="Educational Packet Sniffer (PRODIGY_CS_05). Use only on networks you own or have explicit permission to test."
    )
    p.add_argument("-i", "--iface", default=None, help="Interface to sniff (default: scapy's default)")
    p.add_argument("-f", "--filter", default=None, help='BPF filter (e.g. "tcp or udp", "port 53")')
    p.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = infinite)")
    p.add_argument("-p", "--payload", type=int, default=0, help="Show first N bytes of payload in hex (0 = off)")
    p.add_argument("-o", "--csv", default=None, help="CSV file to write results (appends)")
    p.add_argument("-w", "--pcap", default=None, help="PCAP file to write captured packets")
    p.add_argument("--no-color", action="store_true", help="Disable colored output")
    return p.parse_args()

def payload_preview(pkt, nbytes: int) -> str:
    if nbytes <= 0: return ""
    try:
        if Raw in pkt and pkt[Raw].load:
            data = bytes(pkt[Raw].load)[:nbytes]
            return data.hex()
    except Exception:
        pass
    return ""

def packet_to_row(pkt, iface, payload_len):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    length = len(pkt)
    proto = "OTHER"
    sport = dport = ""
    src = dst = ""

    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst
        if TCP in pkt:
            proto = "TCP"
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
        elif UDP in pkt:
            proto = "UDP"
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
        elif ICMP in pkt:
            proto = "ICMP"
    elif IPv6 in pkt:
        src = pkt[IPv6].src
        dst = pkt[IPv6].dst
        if TCP in pkt:
            proto = "TCP6"
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
        elif UDP in pkt:
            proto = "UDP6"
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
        else:
            proto = "IPv6"
    else:
        proto = pkt.summary().split()[0] if pkt.summary() else "OTHER"

    payload_hex = payload_preview(pkt, payload_len)
    return [ts, iface or conf.iface, src, dst, proto, sport, dport, length, payload_hex]

def print_row(row, use_color=True):
    ts, iface, src, dst, proto, sport, dport, length, payload_hex = row
    if use_color:
        proto_col = {
            "TCP": C.GREEN, "UDP": C.CYAN, "ICMP": C.YELLOW,
            "TCP6": C.GREEN, "UDP6": C.CYAN, "IPv6": C.MAGENTA
        }.get(proto, C.DIM)
        line = (
            f"{C.DIM}{ts}{C.RESET} "
            f"{C.BOLD}{iface}{C.RESET} "
            f"{src} {C.DIM}->{C.RESET} {dst} "
            f"{proto_col}{proto}{C.RESET} "
            f"{(''+str(sport)) if sport else ''}"
            f"{':' if sport and dport else ''}"
            f"{(''+str(dport)) if dport else ''} "
            f"{C.DIM}len={length}{C.RESET}"
        )
        if payload_hex:
            line += f" {C.DIM}payload={payload_hex}{C.RESET}"
    else:
        line = f"{ts} {iface} {src} -> {dst} {proto} {sport}:{dport} len={length}"
        if payload_hex:
            line += f" payload={payload_hex}"
    print(line)

def main():
    args = parse_args()

    if not is_root() and os.name != "nt":
        print("[!] Root privileges recommended on Linux/macOS for live sniffing (try: sudo).")
    if args.iface:
        conf.iface = args.iface

    csv_writer = None
    csv_file = None
    if args.csv:
        csv_exists = os.path.exists(args.csv)
        csv_file = open(args.csv, "a", newline="", encoding="utf-8")
        csv_writer = csv.writer(csv_file)
        if not csv_exists:
            csv_writer.writerow(["timestamp","iface","src","dst","proto","sport","dport","length","payload_hex"])

    print("[*] Starting capture")
    print(f"    Interface: {args.iface or conf.iface}")
    if args.filter: print(f"    BPF filter: {args.filter}")
    if args.count:  print(f"    Packet count: {args.count}")
    if args.payload: print(f"    Payload preview: first {args.payload} bytes (hex)")
    if args.csv: print(f"    CSV: {args.csv}")
    if args.pcap: print(f"    PCAP: {args.pcap}")
    print("    Press Ctrl+C to stop.\n")

    captured = []

    def handle(pkt):
        row = packet_to_row(pkt, args.iface, args.payload)
        print_row(row, use_color=not args.no_color)
        if csv_writer:
            csv_writer.writerow(row)
        if args.pcap is not None:
            captured.append(pkt)

    try:
        sniff(
            iface=args.iface,
            filter=args.filter,
            prn=handle,
            count=args.count if args.count > 0 else 0,
            store=False  # we manage our own list if writing pcap at the end
        )
    except PermissionError:
        print("[!] Permission denied. On Linux/macOS run with: sudo python3 packet_sniffer.py ...")
    except KeyboardInterrupt:
        pass
    finally:
        if args.pcap and captured:
            # write pcap at the end
            try:
                from scapy.all import wrpcap
                wrpcap(args.pcap, captured)
                print(f"[*] Saved PCAP to {args.pcap}")
            except Exception as e:
                print(f"[!] Failed to write PCAP: {e}")
        if csv_file:
            csv_file.close()
        print("[*] Capture stopped. Stay ethical: only sniff traffic on networks you own or have explicit permission to test.")

if __name__ == "__main__":
    main()

