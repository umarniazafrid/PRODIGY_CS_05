cat > README.md << 'MD'
# PRODIGY_CS_05 — Network Packet Analyzer (Python / Scapy)

Task-05 for my **Cyber Security Internship @ Prodigy InfoTech**.

## 🔹 What it does
A minimal, educational packet sniffer that:
- Captures live packets on a chosen interface
- Prints timestamp, interface, `src -> dst`, protocol, ports, and length
- Optional payload preview (first N bytes in hex)
- Optional CSV export
- Optional PCAP output (save all captured packets)

> ⚠️ **Ethical Notice**  
> Use **only** on networks/systems you own or where you have **explicit written permission**. This tool is for **learning** and **self-assessment**. Misuse may violate laws or policies.

## ✅ Requirements
- Python 3.8+
- `scapy`  
Install:
pip install -r requirements.txt
