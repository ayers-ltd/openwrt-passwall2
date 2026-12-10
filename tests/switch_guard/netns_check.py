"""Real IPv4/IPv6 packet tests. Invoke ONLY inside unshare --net.

Creates child network namespaces by PID, with no named namespaces or mounts.
Needs root/CAP_NET_ADMIN, ip, nft, conntrack and Lua 5.1.
"""
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import threading

from test_switch_guard import plan, run_helper
ACCEPTED = {}


def echo_server(address, port, family, udp=False):
    sock = socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((address, port))
    if not udp:
        sock.listen()

    def connection(peer):
        try:
            while True:
                data = peer.recv(4096)
                if not data:
                    break
                peer.sendall(data)
        except OSError:
            pass
        finally:
            peer.close()

    def listen():
        while True:
            if udp:
                data, peer = sock.recvfrom(4096)
                sock.sendto(data, peer)
            else:
                peer, _ = sock.accept()
                ACCEPTED[peer.getpeername()[1]] = peer
                threading.Thread(target=connection, args=(peer,), daemon=True).start()

    threading.Thread(target=listen, daemon=True).start()
    return sock


def actor():
    peers, listeners = {}, []
    print(json.dumps({"ready": True}), flush=True)
    for line in sys.stdin:
        command = json.loads(line)
        try:
            action = command["action"]
            if action == "serve":
                for address in command["addresses"]:
                    family = socket.AF_INET6 if ":" in address else socket.AF_INET
                    for udp in (False, True):
                        listeners.append(echo_server(address, command["port"], family, udp))
                answer = {"ok": True}
            elif action == "open":
                family = socket.AF_INET6 if ":" in command["address"] else socket.AF_INET
                sock = socket.socket(family, socket.SOCK_DGRAM if command.get("udp") else socket.SOCK_STREAM)
                sock.settimeout(3)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if command.get("source_port"):
                    sock.bind((command["source"], command["source_port"]))
                sock.connect((command["address"], command["port"]))
                peers[command["id"]] = sock
                answer = {"ok": True, "port": sock.getsockname()[1]}
            elif action == "send":
                sock = peers[command["id"]]
                sock.sendall(b"guard-packet-test\n")
                answer = {"ok": sock.recv(4096) == b"guard-packet-test\n"}
            elif action == "receive":
                answer = {"ok": bool(peers[command["id"]].recv(4096))}
            elif action == "push":
                ACCEPTED[command["port"]].sendall(b"old-server-data\n")
                answer = {"ok": True}
            elif action == "close":
                peers.pop(command["id"]).close()
                answer = {"ok": True}
            else:
                raise ValueError(action)
        except OSError as error:
            answer = {"ok": False, "error": type(error).__name__, "errno": error.errno}
        print(json.dumps(answer), flush=True)


def run(*args, input=None):
    return subprocess.run(args, input=input, text=True, check=True, capture_output=True).stdout


class Actor:
    def __init__(self, isolated=True):
        command = ([shutil_which_unshare(), "--net", "--"] if isolated else []) + [
            sys.executable, str(Path(__file__).resolve()), "actor"]
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert self.response()["ready"]

    def response(self):
        assert select.select([self.proc.stdout], [], [], 5)[0], "actor timeout"
        return json.loads(self.proc.stdout.readline())

    def call(self, action, **kwargs):
        self.proc.stdin.write(json.dumps({"action": action, **kwargs}) + "\n")
        self.proc.stdin.flush()
        return self.response()

    def ip(self, *args):
        return run("nsenter", "-t", str(self.proc.pid), "-n", "--", "ip", *args)

    def close(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)


def shutil_which_unshare():
    import shutil
    return shutil.which("unshare")


def main():
    # Mandatory guard against accidental execution on the host/router network.
    assert os.environ.get("PW2_NETNS_TEST") == "1"
    assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"), "run under unshare --net"
    conntrack = os.environ.get("PW2_TEST_CONNTRACK", "conntrack")
    with tempfile.TemporaryDirectory(dir=os.environ.get("PW2_TEST_TMP")) as directory:
        directory = Path(directory)
        source = directory / "plan"
        source.write_text("__plan__")
        client, server, router = Actor(), Actor(), Actor(False)
        try:
            run("ip", "link", "set", "lo", "up")
            for name, actor_peer in (("lan-test", client), ("wan-test", server)):
                run("ip", "link", "add", name, "type", "veth", "peer", "name", "peer-" + name)
                run("ip", "link", "set", "peer-" + name, "netns", str(actor_peer.proc.pid))
                run("ip", "link", "set", name, "up")
                actor_peer.ip("link", "set", "lo", "up")
                actor_peer.ip("link", "set", "peer-" + name, "up")
            for dev, address in [
                ("lan-test", "172.20.0.1/24"), ("wan-test", "203.0.113.1/24"),
                ("lan-test", "fd00:1::1/64"), ("wan-test", "2001:db8:1::1/64"),
            ]:
                run("ip", "addr", "add", address, "dev", dev, *([] if "." in address else ["nodad"]))
            for actor_peer, dev, address in [
                (client, "peer-lan-test", "172.20.0.2/24"), (server, "peer-wan-test", "203.0.113.2/24"),
                (client, "peer-lan-test", "fd00:1::2/64"), (server, "peer-wan-test", "2001:db8:1::2/64"),
            ]:
                actor_peer.ip("addr", "add", address, "dev", dev, *([] if "." in address else ["nodad"]))
            client.ip("route", "add", "default", "via", "172.20.0.1")
            client.ip("-6", "route", "add", "default", "via", "fd00:1::1")
            server.ip("route", "add", "default", "via", "203.0.113.1")
            server.ip("-6", "route", "add", "default", "via", "2001:db8:1::1")
            run("sysctl", "-qw", "net.ipv4.ip_forward=1")
            run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
            # A real fw4 router already tracks established flows before Passwall
            # starts. Enable conntrack before opening the baseline sockets.
            run("nft", "-f", "-", input=(
                "add table inet fw4\n"
                "add chain inet fw4 forward { type filter hook forward priority 0; policy accept; }\n"
                "add rule inet fw4 forward ct state established,related accept\n"))
            assert server.call("serve", addresses=["203.0.113.2", "2001:db8:1::2"], port=18080)["ok"]
            assert router.call("serve", addresses=["172.20.0.1"], port=18080)["ok"]
            old_ports = {}
            for ident, address in [("idle4", "203.0.113.2"), ("active4", "203.0.113.2"),
                                   ("downlink4", "203.0.113.2"),
                                   ("idle6", "2001:db8:1::2"), ("management", "172.20.0.1")]:
                answer = client.call("open", id=ident, address=address, port=18080)
                assert answer["ok"], (ident, address, answer)
                old_ports[ident] = answer["port"]
                assert client.call("send", id=ident)["ok"]
            assert client.call("open", id="udp4", address="203.0.113.2", port=18080, udp=True)["ok"]
            assert client.call("send", id="udp4")["ok"]

            rules = run_helper("render", source, plan=plan()).stdout
            run("nft", "-f", "-", input=rules)
            # Re-arming must be atomic/idempotent and must not clear old tuple sets.
            run("nft", "-f", "-", input=rules)
            snapshot = run(conntrack, "-L", "-f", "ipv4", "-o", "extended")
            snapshot += run(conntrack, "-L", "-f", "ipv6", "-o", "extended")
            assert "src=172.20.0.2" in snapshot and "src=fd00:1::2" in snapshot, snapshot
            (directory / "connections").write_text(snapshot)
            stale = run_helper("snapshot", directory / "connections").stdout
            run("nft", "-f", "-", input=stale)
            assert not client.call("open", id="blocked", address="203.0.113.2", port=18080)["ok"]
            assert not client.call("open", id="blocked6", address="2001:db8:1::2", port=18080)["ok"]
            assert server.call("push", port=old_ports["downlink4"])["ok"]
            downlink = client.call("receive", id="downlink4")
            assert not downlink["ok"], downlink
            active = client.call("send", id="active4")
            assert not active["ok"] and active["error"] != "TimeoutError", active
            assert client.call("send", id="management")["ok"], "management was interrupted"
            print("PASS: IPv4 block, active TCP reset and management bypass", flush=True)
            print("PASS: old server-pushed data cannot reach the client during protection", flush=True)

            # A normal fw4 reload flushes only its own table. Protection must survive.
            run("nft", "-f", "-", input="add table inet fw4\nflush table inet fw4\n")
            assert not client.call("open", id="still-blocked", address="203.0.113.2", port=18080)["ok"]
            udp_rules = "\n".join(line for line in stale.splitlines() if " old_udp" in line)
            run("nft", "-f", "-", input=(
                "flush set inet pw2_switch_guard old_udp4\n"
                "flush set inet pw2_switch_guard old_udp6\n" + udp_rules +
                "\nflush chain inet pw2_switch_guard blocked\n"))
            for ident in ("idle4", "idle6", "udp4"):
                answer = client.call("send", id=ident)
                assert not answer["ok"] and answer["error"] != "TimeoutError", (ident, answer)
            print("PASS: fw4 table reload preserves protection; idle IPv4/IPv6 TCP and UDP reset after release", flush=True)
            for ident, address in [("new4", "203.0.113.2"), ("new6", "2001:db8:1::2")]:
                opened = client.call("open", id=ident, address=address, port=18080)
                assert opened["ok"], opened
                assert client.call("send", id=ident)["ok"]
            client.call("close", id="idle4")
            reused = client.call("open", id="reused", address="203.0.113.2", port=18080,
                                 source="172.20.0.2", source_port=old_ports["idle4"])
            assert reused["ok"] and client.call("send", id="reused")["ok"], reused
            assert client.call("open", id="fresh-udp", address="203.0.113.2", port=18080, udp=True)["ok"]
            assert client.call("send", id="fresh-udp")["ok"]
            print("PASS: fresh IPv4/IPv6 connections work after release", flush=True)
            print("PASS: a fresh TCP handshake can reuse an old source port; fresh UDP works", flush=True)

            # REDIRECT/DNAT input must use the original public destination, not bypass
            # merely because the rewritten destination is the router's private IP.
            run("nft", "-f", "-", input=rules)
            run("nft", "-f", "-", input=(
                "add table ip test_nat\n"
                "add chain ip test_nat pre { type nat hook prerouting priority dstnat; }\n"
                "add rule ip test_nat pre ip daddr 203.0.113.77 tcp dport 18080 dnat to 172.20.0.1:18080\n"))
            assert not client.call("open", id="dnat-blocked", address="203.0.113.77", port=18080)["ok"]
            run("nft", "flush", "chain", "inet", "pw2_switch_guard", "blocked")
            assert client.call("open", id="dnat-open", address="203.0.113.77", port=18080)["ok"]
            assert client.call("send", id="dnat-open")["ok"]
            print("PASS: redirected public traffic is blocked, then works after release", flush=True)
        finally:
            for actor_peer in (client, server, router):
                actor_peer.close()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "actor":
        actor()
    else:
        main()
