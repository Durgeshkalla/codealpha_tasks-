"""network_sniffer.py
A simple network sniffer using scapy.
Usage:
    sudo python3 network_sniffer.py --iface <interface> --count 100 --save captured.pcap
Dependencies: scapy
Install: pip install scapy
"""
import argparse
import sys
from scapy.all import sniff, IP, TCP, UDP, ICMP, wrpcap

captured_packets = []

def packet_callback(packet):
    if IP in packet:
        ip_layer = packet[IP]
        proto = ip_layer.proto
        info = {
            "src": ip_layer.src,
            "dst": ip_layer.dst,
            "proto": proto
        }
        if TCP in packet:
            info.update({"type":"TCP", "sport": packet[TCP].sport, "dport": packet[TCP].dport})
        elif UDP in packet:
            info.update({"type":"UDP", "sport": packet[UDP].sport, "dport": packet[UDP].dport})
        elif ICMP in packet:
            info.update({"type":"ICMP", "icmp_type": packet[ICMP].type})
        else:
            info.update({"type":"OTHER"})
        captured_packets.append(packet)
        print(f"[+] {info['src']} -> {info['dst']} | {info['type']}", end="\n")


def main():
    parser = argparse.ArgumentParser(description='Basic Network Sniffer (use ethically)')
    parser.add_argument('--iface', help='Interface to listen on (e.g., eth0, wlan0)', default=None)
    parser.add_argument('--count', help='Number of packets to capture (0 for infinite)', type=int, default=0)
    parser.add_argument('--save', help='Save captured packets to pcap file', default=None)
    args = parser.parse_args()

    print("*** Starting Network Sniffer (press Ctrl+C to stop) ***")
    try:
        packets = sniff(prn=packet_callback, iface=args.iface, count=args.count)
    except PermissionError:
        print('Permission denied: you might need to run as root/administrator.')
        sys.exit(1)
    except Exception as e:
        print('Error:', e)
        sys.exit(1)

    if args.save:
        try:
            wrpcap(args.save, captured_packets or packets)
            print(f"Saved captured packets to {args.save}")
        except Exception as e:
            print('Failed to save pcap:', e)

if __name__ == '__main__':
    main()