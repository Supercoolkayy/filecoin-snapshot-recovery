#!/usr/bin/python3 -I
"""One-way UID-specific limit and outage, installed root-owned on a disposable VM."""
import ipaddress
import json
import os
import socket
import subprocess
import sys

NFT = "/usr/sbin/nft"
TABLE = "fil_phase2"
REFERENCE = "api.calibration.node.glif.io"


def addresses(host):
    return sorted({str(ipaddress.ip_address(row[4][0]))
                   for row in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)})


def rules(uid, primary, reference):
    if not primary or not reference or set(primary).intersection(reference):
        raise ValueError("Ambiguous address sets")
    commands = []
    for group, action in ((primary, 'counter reject comment "primary"'),
                          (reference, 'tcp dport 443 counter accept comment "reference"')):
        for address in group:
            ip = ipaddress.ip_address(address)
            if not ip.is_global:
                raise ValueError("Expected public addresses")
            family = "ip" if ip.version == 4 else "ip6"
            commands.append(f"add rule inet {TABLE} locked {family} daddr {ip} {action}")
    # Default-deny web traffic including new DNS answers and QUIC. Peer transports
    # on other ports, DNS and local RPC remain available.
    for protocol in ("tcp", "udp"):
        commands.append(f'add rule inet {TABLE} locked {protocol} dport {{ 80, 443 }} '
                        'counter reject comment "web"')
    commands.append(f"add rule inet {TABLE} outbound meta skuid {int(uid)} jump locked")
    return "\n".join(commands) + "\n"


def install(uid, mode):
    limit = {"full": 24, "continuity": 12}[mode] * 1024
    return f"""create table inet {TABLE}
add chain inet {TABLE} outbound {{ type filter hook output priority -10; policy accept; }}
add chain inet {TABLE} locked
add rule inet {TABLE} outbound oifname "lo" accept
add rule inet {TABLE} outbound meta skuid {uid} quota over {limit} mbytes counter reject comment "limit"
add rule inet {TABLE} outbound meta skuid {uid} counter comment "traffic"
"""


def main():
    import pwd
    uid = pwd.getpwnam("filpilot").pw_uid
    if os.geteuid() != 0 or uid == 0:
        raise PermissionError("Dedicated Linux account required")
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "install":
        script = install(uid, args[1])
    elif args == ["block"]:
        primary = json.loads(sys.stdin.read(8192))
        if not isinstance(primary, list) or len(primary) > 64:
            raise ValueError("Unexpected address count")
        script = rules(uid, primary, addresses(REFERENCE))
    elif args == ["status"]:
        script = None
    else:
        raise ValueError("Unknown operation")
    if script:
        subprocess.run([NFT, "-f", "-"], check=True, text=True, input=script)
    subprocess.run([NFT, "-nn", "list", "table", "inet", TABLE], check=True)


if __name__ == "__main__":
    main()
