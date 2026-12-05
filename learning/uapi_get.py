#!/usr/bin/env python3
"""Talk to a wireguard-go UAPI socket directly and print the raw "get" output.

`wg show` only prints keys it knows about, so the custom `handshake_count`
key added on the `learning` branch is only visible through the raw protocol.
See https://www.wireguard.com/xplatform/#configuration-protocol

Usage: sudo python3 learning/uapi_get.py <interface> [--show-private-key]
"""
import socket
import sys


def uapi_get(iface: str) -> str:
    path = f"/var/run/wireguard/{iface}.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(path)
        s.sendall(b"get=1\n\n")
        buf = b""
        while not buf.endswith(b"\n\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    return buf.decode()


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    show_private = "--show-private-key" in sys.argv[2:]
    for line in uapi_get(sys.argv[1]).splitlines():
        if line.startswith("private_key=") and not show_private:
            line = "private_key=(hidden)"
        if line:
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
