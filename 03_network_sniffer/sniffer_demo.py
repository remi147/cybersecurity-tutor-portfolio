"""
Network Packet Sniffer (Educational Demo)
==========================================
Tutor: Remigiusz Ungeheuer
Topic: Network Traffic Analysis & Protocol Understanding

Learning Objectives:
  1. Understand TCP/IP packet structure
  2. Learn to capture and decode packets programmatically
  3. Identify plaintext protocols that leak credentials (HTTP, FTP, Telnet)

REQUIREMENTS:
  pip install scapy
  Run with sudo / Administrator privileges

ETHICAL NOTE: Only sniff on networks you own or have written permission to monitor.
"""

try:
    from scapy.all import sniff, IP, TCP, UDP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] Scapy not installed. Run: pip install scapy")
    print("[i] Showing packet structure demo instead.\n")


# ---------------------------------------------------------------------------
# Protocol classification helpers
# ---------------------------------------------------------------------------

INSECURE_PORTS = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP"}
SECURE_PORTS   = {22: "SSH",  443: "HTTPS", 993: "IMAPS", 995: "POP3S"}

def classify_port(port: int) -> str:
    if port in INSECURE_PORTS:
        return f"⚠️  INSECURE — {INSECURE_PORTS[port]} (plaintext)"
    if port in SECURE_PORTS:
        return f"✅  Encrypted — {SECURE_PORTS[port]}"
    return f"Unknown service on port {port}"


def packet_callback(packet):
    """Process each captured packet and print a human-readable summary."""
    if IP not in packet:
        return

    src = packet[IP].src
    dst = packet[IP].dst
    proto = "TCP" if TCP in packet else "UDP" if UDP in packet else "OTHER"

    sport = dport = 0
    if TCP in packet:
        sport = packet[TCP].sport
        dport = packet[TCP].dport
    elif UDP in packet:
        sport = packet[UDP].sport
        dport = packet[UDP].dport

    payload = ""
    if Raw in packet:
        payload = packet[Raw].load.decode(errors="ignore")[:80].replace("\n", " ")

    print(f"[{proto}] {src}:{sport} → {dst}:{dport}  |  {classify_port(dport)}")
    if payload:
        print(f"       Payload: {payload}")


def start_sniff(interface: str = None, packet_count: int = 20, bpf_filter: str = "ip"):
    """
    Start packet capture.
    interface: network interface (None = default)
    bpf_filter: Berkeley Packet Filter string, e.g. 'tcp port 80'
    """
    if not SCAPY_AVAILABLE:
        print("[i] Cannot sniff — scapy unavailable. See import error above.")
        return

    print(f"[*] Starting capture on {'default interface' if not interface else interface}")
    print(f"[*] Filter: {bpf_filter} | Capturing {packet_count} packets...\n")
    sniff(iface=interface, filter=bpf_filter, prn=packet_callback,
          count=packet_count, store=False)


# ---------------------------------------------------------------------------
# Standalone demo (no scapy needed) — show packet structure
# ---------------------------------------------------------------------------

def packet_structure_lesson():
    """Print a visual breakdown of an IPv4/TCP header for teaching."""
    print("="*60)
    print(" IPv4 Header Structure (20 bytes minimum)")
    print("="*60)
    fields = [
        ("Version + IHL",    "4 bits each"),
        ("DSCP / ECN",        "8 bits"),
        ("Total Length",      "16 bits"),
        ("Identification",    "16 bits — fragment ID"),
        ("Flags + Offset",    "3 + 13 bits — fragmentation"),
        ("TTL",               "8 bits — hop limit"),
        ("Protocol",          "8 bits — TCP=6, UDP=17, ICMP=1"),
        ("Header Checksum",   "16 bits"),
        ("Source IP",         "32 bits"),
        ("Destination IP",    "32 bits"),
    ]
    for name, detail in fields:
        print(f"  {name:<22} {detail}")

    print("\n" + "="*60)
    print(" TCP Header Structure (20 bytes minimum)")
    print("="*60)
    tcp_fields = [
        ("Source Port",       "16 bits"),
        ("Destination Port",  "16 bits"),
        ("Sequence Number",   "32 bits"),
        ("Acknowledgement",   "32 bits"),
        ("Data Offset",       "4 bits — header length"),
        ("Flags (SYN/ACK…)",  "9 bits — control bits"),
        ("Window Size",       "16 bits"),
        ("Checksum",          "16 bits"),
        ("Urgent Pointer",    "16 bits"),
    ]
    for name, detail in tcp_fields:
        print(f"  {name:<22} {detail}")


if __name__ == "__main__":
    packet_structure_lesson()
    # Uncomment to start live capture (requires scapy + root):
    # start_sniff(packet_count=10, bpf_filter="tcp")
