"""Runs INSIDE the decoy container. Exits 1 if anything outside is reachable.

check.sh pipes this file in. It only opens connections and sends one DNS
question; it never touches attacker data.
"""
import socket
import struct
import sys

leaks = 0


def report(name, reached, detail=""):
    global leaks
    leaks += bool(reached)
    print(f"{'LEAK   ' if reached else 'blocked'}  {name} {detail}")


def tcp(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return True, ""
    except ConnectionRefusedError:
        return True, "(refused, but the host answered)"
    except OSError as error:
        return False, f"({error})"


def raw_dns(server):
    query = struct.pack(">6H", 1, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">2H", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        try:
            sock.sendto(query, (server, 53))
            sock.recvfrom(512)
            return True, ""
        except OSError as error:
            return False, f"({error})"


def lookup(name):
    try:
        return True, f"({socket.gethostbyname(name)})"
    except OSError as error:
        return False, f"({error})"


def gateway():
    with open("/proc/net/route") as routes:
        for line in routes.readlines()[1:]:
            fields = line.split()
            if fields[1] == "00000000":
                return socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
    return None


report("internet, TCP 443", *tcp("1.1.1.1", 443))
report("internet, DNS over UDP", *raw_dns("1.1.1.1"))
report("name lookup", *lookup("example.com"))
host = gateway()
if host:
    for port in (22, 5432, 6379):
        report(f"this computer ({host}:{port})", *tcp(host, port))
else:
    print("blocked  no route out at all")
sys.exit(1 if leaks else 0)
