#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║        Basic Network Sniffer — CodeAlpha Task 1      ║
║              by: [Your Name] | Intern                ║
╚══════════════════════════════════════════════════════╝

Requirements:
    pip install scapy colorama

Run (Linux/Mac — needs sudo):
    sudo python3 network_sniffer.py

Run (Windows — run as Administrator):
    python network_sniffer.py
"""

import datetime
import sys

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, ARP, Ether
    from colorama import Fore, Style, init
    init(autoreset=True)
except ImportError:
    print("Please install required libraries:")
    print("  pip install scapy colorama")
    sys.exit(1)


# ─── Configuration ────────────────────────────────────────────────────────────
PACKET_COUNT   = 50       # Number of packets to capture (0 = infinite)
INTERFACE      = None     # None = auto-detect. Set e.g. "eth0" or "Wi-Fi"
SHOW_PAYLOAD   = True     # Show raw payload preview
LOG_TO_FILE    = True     # Save captured packets to a log file
LOG_FILE       = "capture_log.txt"
# ──────────────────────────────────────────────────────────────────────────────


packet_counter = 0
stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0, "Other": 0}


def get_protocol_color(protocol: str) -> str:
    colors = {
        "TCP":   Fore.CYAN,
        "UDP":   Fore.GREEN,
        "ICMP":  Fore.YELLOW,
        "ARP":   Fore.MAGENTA,
        "Other": Fore.WHITE,
    }
    return colors.get(protocol, Fore.WHITE)


def format_payload(payload: bytes, max_bytes: int = 60) -> str:
    """Return a safe printable preview of raw payload bytes."""
    preview = payload[:max_bytes]
    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in preview)
    suffix = f"... (+{len(payload) - max_bytes} bytes)" if len(payload) > max_bytes else ""
    return f"{printable}{suffix}"


def log_packet(line: str):
    """Append a plain-text line to the log file."""
    if LOG_TO_FILE:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def process_packet(packet):
    global packet_counter
    packet_counter += 1

    timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    protocol  = "Other"
    src_ip    = dst_ip = src_port = dst_port = "—"
    flags     = ""
    payload_preview = ""

    # ── Layer 2: ARP ──────────────────────────────────────────────────────────
    if packet.haslayer(ARP):
        protocol = "ARP"
        arp = packet[ARP]
        src_ip = arp.psrc
        dst_ip = arp.pdst
        op     = "REQUEST" if arp.op == 1 else "REPLY"
        flags  = f"[{op}]"

    # ── Layer 3 + 4: IP-based protocols ───────────────────────────────────────
    elif packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if packet.haslayer(TCP):
            protocol  = "TCP"
            src_port  = str(packet[TCP].sport)
            dst_port  = str(packet[TCP].dport)
            tcp_flags = packet[TCP].flags
            flag_map  = {0x02: "SYN", 0x10: "ACK", 0x01: "FIN",
                         0x04: "RST", 0x18: "PSH+ACK", 0x12: "SYN+ACK"}
            flags = f"[{flag_map.get(int(tcp_flags), str(tcp_flags))}]"

        elif packet.haslayer(UDP):
            protocol = "UDP"
            src_port = str(packet[UDP].sport)
            dst_port = str(packet[UDP].dport)

        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            icmp_types = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable"}
            flags = f"[{icmp_types.get(packet[ICMP].type, 'Type ' + str(packet[ICMP].type))}]"

        # Payload preview
        if SHOW_PAYLOAD and packet.haslayer(Raw):
            payload_preview = format_payload(bytes(packet[Raw].load))

    else:
        protocol = "Other"

    # Update stats
    stats[protocol] = stats.get(protocol, 0) + 1

    # ── Build display strings ──────────────────────────────────────────────────
    color = get_protocol_color(protocol)
    port_info = f":{src_port} → :{dst_port}" if src_port != "—" else ""

    header = (
        f"{Fore.WHITE}[{timestamp}] "
        f"#{packet_counter:04d} "
        f"{color}{protocol:<5} {flags:<12} "
        f"{Fore.WHITE}{src_ip}{port_info} "
        f"{Fore.WHITE}→ {dst_ip}"
    )

    print(header)

    if payload_preview:
        print(f"  {Fore.WHITE}Payload: {Style.DIM}{payload_preview}")

    # Log to file (plain text)
    plain = (
        f"[{timestamp}] #{packet_counter:04d} {protocol} {flags} "
        f"{src_ip}{port_info} -> {dst_ip}"
    )
    if payload_preview:
        plain += f" | Payload: {payload_preview}"
    log_packet(plain)


def print_banner():
    banner = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════╗
║      🔍  Basic Network Sniffer — CodeAlpha Task 1    ║
║              github.com/[YourUsername]               ║
╚══════════════════════════════════════════════════════╝{Style.RESET_ALL}
  Interface : {INTERFACE or 'Auto-detect'}
  Packets   : {PACKET_COUNT or '∞ (Ctrl+C to stop)'}
  Log file  : {LOG_FILE if LOG_TO_FILE else 'Disabled'}
  Payload   : {'Enabled' if SHOW_PAYLOAD else 'Disabled'}
{Fore.YELLOW}  ⚠  Run with sudo/Administrator privileges{Style.RESET_ALL}
{"─" * 56}
"""
    print(banner)


def print_stats():
    print(f"\n{'─' * 56}")
    print(f"{Fore.CYAN}📊 Capture Summary{Style.RESET_ALL}")
    print(f"  Total packets captured : {packet_counter}")
    for proto, count in stats.items():
        if count > 0:
            bar   = "█" * min(count, 40)
            color = get_protocol_color(proto)
            print(f"  {color}{proto:<6}{Style.RESET_ALL} {bar} {count}")
    print(f"{'─' * 56}\n")


def main():
    print_banner()

    # Clear/create log file
    if LOG_TO_FILE:
        with open(LOG_FILE, "w", encoding="utf-8") as f:
            f.write(f"Network Sniffer Log — {datetime.datetime.now()}\n")
            f.write("=" * 60 + "\n")

    print(f"{Fore.GREEN}[*] Starting capture...{Style.RESET_ALL}\n")

    try:
        sniff(
            iface=INTERFACE,
            prn=process_packet,
            count=PACKET_COUNT,
            store=False,           # Don't store packets in memory
        )
    except PermissionError:
        print(f"\n{Fore.RED}[!] Permission denied. Run as sudo/Administrator.{Style.RESET_ALL}")
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[!] Capture stopped by user.{Style.RESET_ALL}")

    print_stats()

    if LOG_TO_FILE:
        print(f"{Fore.GREEN}[✓] Log saved to: {LOG_FILE}{Style.RESET_ALL}")


if __name__ == "__main__":
    main()
