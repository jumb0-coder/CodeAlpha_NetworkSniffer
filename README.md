# CodeAlpha_NetworkSniffer

**CodeAlpha Cyber Security Internship — Task 1: Basic Network Sniffer**

This is a simple packet sniffer I built in Python using Scapy. It
watches network traffic and shows basic details about each packet -
where it's from, where it's going, what protocol it uses, and a bit of
the data inside it.

## What it does

- Captures live packets from a network interface
- Recognizes TCP, UDP, and ICMP traffic
- Shows source IP, destination IP, and TTL
- Shows source/destination ports for TCP and UDP
- Shows a short preview of the payload (if there is one)
- Can filter traffic (for example, only HTTP)
- Can stop after a set number of packets
- Can save the capture to a `.pcap` file to open later in Wireshark
- Prints a small summary when you stop it

## What you need

- Python 3.8 or newer
- Scapy: `pip install scapy`
- Admin/root access (capturing packets needs raw socket access)
- On Windows you also need [Npcap](https://npcap.com/) installed

## How to run it

```bash
# basic run, stop with Ctrl+C
sudo python3 sniffer.py

# choose a specific interface
sudo python3 sniffer.py -i eth0

# stop after 50 packets
sudo python3 sniffer.py -c 50

# only capture web traffic
sudo python3 sniffer.py -f "tcp port 80"

# save the capture to a file
sudo python3 sniffer.py -o capture.pcap
```

## Example output

```
[14:32:07] 192.168.1.12 -> 142.250.80.100  protocol=TCP ttl=64
    TCP  sport=51322 dport=443 flags=S

---- Capture Summary ----
Total packets: 42
TCP: 30
UDP: 10
ICMP: 2
Other: 0
```

## How it works (short version)

Every packet has an IP header that tells you where it's from, where
it's going, and which protocol is inside it (TCP = 6, UDP = 17,
ICMP = 1). This script reads that header first, then looks deeper
based on the protocol to pull out port numbers or ICMP details, and
finally checks if there's any readable data attached. It's basically a
small version of what tools like Wireshark do.

## A note on using it responsibly

Only run this on a network you own or have permission to monitor, like
your own home network or a lab setup. Capturing traffic on a network
without permission is against the law in most places.
