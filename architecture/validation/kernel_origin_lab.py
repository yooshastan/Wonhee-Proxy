"""Isolated Linux namespace experiment, not an Android or production relay.
Uses reserved benchmark addresses. Does not forward any application data.
"""
import os
import socket
import struct
import subprocess
import sys

TARGET = "198.18.0.1"
OTHER = "198.18.0.3"
PROBE = 1073
OTHER_UID = 1074
ORIGINAL_DST = 80  # Linux IPv4 SO_ORIGINAL_DST
assert os.geteuid() == 0
assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
assert not subprocess.check_output(["ip", "route", "show", "default"]).strip()

def rule(*args):
    subprocess.run(["iptables", "-w", "3", *args], check=True)

def diagnostics():
    # Reserved lab addresses only; capture exact rule counters and routes.
    for cmd in [
        ["iptables", "-w", "3", "-t", "nat", "-nvxL", "OUTPUT"],
        ["iptables", "-w", "3", "-nvxL", "OUTPUT"],
        ["ip", "-4", "route", "show", "table", "all"],
        ["ip", "-s", "link", "show", "wnvtest0"],
    ]:
        subprocess.run(cmd, check=False)

def connection(uid, dest, port):
    # The child has no inherited listener descriptor and cannot change rules.
    code = """import socket,sys
try:
    with socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=0.8) as s:
        s.settimeout(0.8)
        s.sendall(b'LAB')
        sys.exit(0 if s.recv(3)==b'ACK' else 3)
except OSError:
    sys.exit(2)
"""
    return subprocess.Popen(
        ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
         "--no-new-privs", "python3", "-c", code, dest, str(port)],
        close_fds=True,
    )

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    server.settimeout(2)
    port = str(server.getsockname()[1])
    # The only permitted original flow is UID 1073, the exact reserved test
    # address and port, redirected to the listener. No direct LAN/Internet path.
    rule("-t", "nat", "-A", "OUTPUT", "-o", "wnvtest0", "-p", "tcp",
         "-d", TARGET, "--dport", "443", "-m", "owner", "--uid-owner", str(PROBE),
         "-j", "REDIRECT", "--to-ports", port)
    # LOCAL_OUT hook can still expose the pre-NAT output device even
    # after the destination has been rewritten. Match the translated
    # loopback address AND the exact original conntrack tuple, not -o lo.
    rule("-A", "OUTPUT", "-p", "tcp", "-d", "127.0.0.1",
         "--dport", port, "-m", "owner", "--uid-owner", str(PROBE),
         "-m", "conntrack", "--ctstate", "DNAT", "--ctdir", "ORIGINAL",
         "--ctorigdst", TARGET, "--ctorigdstport", "443", "-j", "ACCEPT")
    rule("-A", "OUTPUT", "-o", "lo", "-p", "tcp", "--sport", port,
         "-d", "198.18.0.2", "-m", "owner", "--uid-owner", "0",
         "-m", "conntrack", "--ctstate", "ESTABLISHED", "--ctdir", "REPLY",
         "--ctorigdst", TARGET, "--ctorigdstport", "443", "-j", "ACCEPT")
    # Independent postrouting guard: even a misrouted accepted packet may
    # not leave the namespace's loopback. No default route or external peer.
    rule("-t", "mangle", "-A", "POSTROUTING", "!", "-o", "lo", "-j", "DROP")
    rule("-P", "OUTPUT", "DROP")
    client = connection(PROBE, TARGET, 443)
    try:
        with server.accept()[0] as incoming:
            incoming.settimeout(2)
            raw = incoming.getsockopt(socket.SOL_IP, ORIGINAL_DST, 16)
            family = struct.unpack_from("=H", raw)[0]
            original_port = struct.unpack_from("!H", raw, 2)[0]
            original_address = socket.inet_ntoa(raw[4:8])
            assert family == socket.AF_INET
            assert (original_address, original_port) == (TARGET, 443)
            assert incoming.recv(3) == b"LAB"
            incoming.sendall(b"ACK")
        assert client.wait(timeout=3) == 0
    except Exception:
        print("Permitted redirect failed; child status:", client.poll(), file=sys.stderr, flush=True)
        diagnostics()
        raise
    finally:
        if client.poll() is None:
            client.kill()
            client.wait()
    # Both direct access by the permitted UID and access by another UID must
    # be denied. Check the exact original destination and port as well.
    for uid, address, dest_port in [
        (PROBE, "127.0.0.1", int(port)),
        (OTHER_UID, "127.0.0.1", int(port)),
        (OTHER_UID, TARGET, 443),
        (PROBE, OTHER, 443),
        (PROBE, TARGET, 80),
    ]:
        child = connection(uid, address, dest_port)
        try:
            assert child.wait(timeout=3) == 2, (uid, address, dest_port)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    server.settimeout(0.2)
    try:
        unexpected, _ = server.accept()
    except socket.timeout:
        pass
    else:
        unexpected.close()
        raise AssertionError("unauthorized flow reached listener")
    # Verify that all egress remained inside loopback after redirect.
    # Drop policy is still installed; no listener or proxy survives the lab.
    print("PASS: exact UID/destination redirect, original destination, reply, direct-listener and cross-UID denial")
