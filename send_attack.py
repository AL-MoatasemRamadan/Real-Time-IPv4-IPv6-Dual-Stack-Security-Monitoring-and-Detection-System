#!/usr/bin/env python3
"""
Standalone helper that sends a single test attack packet via Scapy.

Invoked with root privileges via sudo from app.py (which itself runs as an
unprivileged user inside the venv). Reason for the split: sending a raw
Ethernet frame via sendp() requires CAP_NET_RAW, a privilege that could not
be granted directly to the venv's own Python binary in this environment
(see the attached technical report, Part 2, for the full diagnostic details).

This script runs under the system Python (/usr/bin/python3), which doesn't
have the same problem, and is only invoked the moment the "Simulate Attack"
button is pressed on the dashboard.

Usage:
    sudo /usr/bin/python3 send_attack.py <ndp_spoofing|rogue_router> <interface>
"""
import sys


def main():
    if len(sys.argv) != 3:
        print("usage: send_attack.py <attack_type> <interface>", file=sys.stderr)
        sys.exit(2)

    attack_type, iface = sys.argv[1], sys.argv[2]

    from scapy.all import Ether, IPv6, ICMPv6ND_NA, ICMPv6ND_RA, sendp

    if attack_type == 'ndp_spoofing':
        pkt = (Ether(dst='33:33:00:00:00:01') /
               IPv6(src='2001:db8::1', dst='ff02::1') /
               ICMPv6ND_NA(tgt='2001:db8::2'))
    elif attack_type == 'rogue_router':
        # routerlifetime=0 so devices don't actually start using this fake router
        pkt = (Ether(dst='33:33:00:00:00:01') /
               IPv6(src='fe80::666', dst='ff02::1') /
               ICMPv6ND_RA(routerlifetime=0))
    else:
        print(f"unknown attack type: {attack_type}", file=sys.stderr)
        sys.exit(1)

    sendp(pkt, iface=iface, verbose=False)
    print("OK")


if __name__ == "__main__":
    main()
