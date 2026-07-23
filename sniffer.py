#!/usr/bin/env python3
# Basic Network Sniffer
# CodeAlpha Cyber Security Internship - Task 1
#
# This script uses Scapy to capture network packets and show basic
# info about them - where they come from, where they are going, what
# protocol they use, and a small preview of the data they carry.
#
# How to run (needs admin/root access to capture packets):
#   sudo python3 sniffer.py
#   sudo python3 sniffer.py -i eth0
#   sudo python3 sniffer.py -c 50
#   sudo python3 sniffer.py -f "tcp port 80"
#   sudo python3 sniffer.py -o capture.pcap

import argparse
import sys
from datetime import datetime

try:
    from scapy.all import sniff, wrpcap, IP, TCP, UDP, ICMP, Raw
except ImportError:
    sys.exit("Scapy is not installed. Run: pip install scapy")

protocol_names = {1: "ICMP", 6: "TCP", 17: "UDP"}

packet_count = {"total": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}
saved_packets = []


def get_transport_info(packet):
    # look at the TCP/UDP/ICMP layer and return a short line about it
    if TCP in packet:
        t = packet[TCP]
        return f"TCP  sport={t.sport} dport={t.dport} flags={t.flags}"
    if UDP in packet:
        u = packet[UDP]
        return f"UDP  sport={u.sport} dport={u.dport}"
    if ICMP in packet:
        i = packet[ICMP]
        return f"ICMP type={i.type} code={i.code}"
    return None


def get_payload_preview(packet, limit=80):
    # grab a short readable preview of the packet's data, if it has any
    if Raw not in packet:
        return None
    data = bytes(packet[Raw].load)
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        text = str(data)
    text = text.replace("\n", " ").replace("\r", " ")
    if len(text) > limit:
        text = text[:limit] + "..."
    return f"{text} ({len(data)} bytes)"


def handle_packet(packet, save_list=None):
    if IP not in packet:
        return

    ip = packet[IP]
    proto = protocol_names.get(ip.proto, "Other")
    packet_count["total"] += 1
    packet_count[proto] = packet_count.get(proto, 0) + 1

    now = datetime.now().strftime("%H:%M:%S")
    print(f"\n[{now}] {ip.src} -> {ip.dst}  protocol={proto} ttl={ip.ttl}")

    info = get_transport_info(packet)
    if info:
        print("   ", info)

    preview = get_payload_preview(packet)
    if preview:
        print("    payload:", preview)

    if save_list is not None:
        save_list.append(packet)


def show_summary():
    print("\n---- Capture Summary ----")
    print("Total packets:", packet_count["total"])
    print("TCP:", packet_count["TCP"])
    print("UDP:", packet_count["UDP"])
    print("ICMP:", packet_count["ICMP"])
    print("Other:", packet_count["Other"])


def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer (CodeAlpha Task 1)")
    parser.add_argument("-i", "--interface", help="network interface to use")
    parser.add_argument("-c", "--count", type=int, default=0, help="number of packets to capture (0 = no limit)")
    parser.add_argument("-f", "--filter", dest="bpf_filter", help="filter, e.g. 'tcp port 80'")
    parser.add_argument("-o", "--output", help="save captured packets to this pcap file")
    args = parser.parse_args()

    print("Basic Network Sniffer - CodeAlpha Task 1")
    print("Press Ctrl+C to stop\n")

    try:
        sniff(
            iface=args.interface,
            filter=args.bpf_filter,
            count=args.count,
            prn=lambda pkt: handle_packet(pkt, save_list=saved_packets if args.output else None),
            store=False,
        )
    except PermissionError:
        sys.exit("Permission denied. Try running with sudo/admin rights.")
    except KeyboardInterrupt:
        pass
    finally:
        show_summary()
        if args.output and saved_packets:
            wrpcap(args.output, saved_packets)
            print(f"Saved {len(saved_packets)} packets to {args.output}")


if __name__ == "__main__":
    main()
