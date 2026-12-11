import ipaddress
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dual_vpn_router.config import load
from dual_vpn_router.dns import Relay
from dual_vpn_router.network import Network
from dual_vpn_router.proxy import (
    ATYP_DOMAIN,
    ATYP_IPV4,
    CMD_CONNECT,
    CMD_UDP_ASSOCIATE,
    REP_ADDRESS_TYPE_NOT_SUPPORTED,
    REP_COMMAND_NOT_SUPPORTED,
    REP_HOST_UNREACHABLE,
    REP_NETWORK_UNREACHABLE,
    REP_NOT_ALLOWED,
    REP_SUCCEEDED,
    EgressProxy,
    build_udp_datagram,
    parse_udp_datagram,
    recv_exact,
)
from dual_vpn_router.runtime import Daemon, request

ROOT = Path(__file__).resolve().parents[1]


def socks5_request(proxy_port, command, atyp, host, port):
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    sock.settimeout(5)
    sock.sendall(b"\x05\x01\x00")
    method_reply = recv_exact(sock, 2)
    assert method_reply == b"\x05\x00", method_reply
    if atyp == ATYP_IPV4:
        addr_bytes = socket.inet_aton(host)
    elif atyp == ATYP_DOMAIN:
        encoded = host.encode("ascii")
        addr_bytes = bytes([len(encoded)]) + encoded
    else:
        addr_bytes = b"\x00" * 16
    sock.sendall(bytes([5, command, 0, atyp]) + addr_bytes + struct.pack("!H", port))
    head = recv_exact(sock, 4)
    assert head[0] == 5
    reply_code = head[1]
    reply_atyp = head[3]
    if reply_atyp == ATYP_IPV4:
        bound_host = socket.inet_ntoa(recv_exact(sock, 4))
    else:
        bound_host = ""
        recv_exact(sock, 16)
    bound_port = struct.unpack("!H", recv_exact(sock, 2))[0]
    return sock, reply_code, bound_host, bound_port


def make_dns_answer(ip="192.168.99.53"):
    def upstream(packet, server, interface, **kwargs):
        response = packet[:2] + b"\x81\x80\0\x01\0\x01\0\0\0\0" + packet[12:]
        return response + b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + socket.inet_aton(ip)

    return upstream


def start_tcp_echo_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    port = server.getsockname()[1]
    stop = threading.Event()

    def serve():
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2)
                data = conn.recv(4096)
                if data:
                    conn.sendall(b"echo:" + data)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def close():
        stop.set()
        server.close()
        thread.join(timeout=2)

    return port, close


class LoopbackEgressProxy(unittest.TestCase):
    def setUp(self):
        self.cfg = load(ROOT / "examples/config.json")
        self.gateways = self.cfg["gateways"]
        self.states = {
            "a": {
                "state": "connected",
                "interface": "utun80",
                "dns_servers": ["192.168.10.53"],
            },
            "b": {
                "state": "connected",
                "interface": "utun81",
                "dns_servers": ["192.168.20.53"],
            },
        }
        self.dns_resources = {}
        self.tcp_calls = []
        self.udp_calls = []
        self.echo_port, self.close_echo = start_tcp_echo_server()
        self.relay = Relay(
            self.gateways,
            lambda name: dict(self.states[name]),
            upstream=make_dns_answer("192.168.99.53"),
            on_response=lambda name, iface, addrs: self.dns_resources.setdefault(
                name, set()
            ).update(addrs),
        )
        self.proxy = EgressProxy(
            self.gateways,
            lambda name: dict(self.states[name]),
            self.ip_owner,
            EgressProxy.resolver_from_relay(self.relay),
            tcp_dialer=self.fake_dial_tcp,
            udp_opener=self.fake_open_udp,
        )
        self.proxy.start()

    def tearDown(self):
        self.proxy.close()
        self.relay.udp.server_close()
        self.relay.tcp.server_close()
        self.close_echo()

    def ip_owner(self, address, port=None):
        ip = ipaddress.IPv4Address(address)
        for gateway in self.gateways:
            if any(ip in ipaddress.IPv4Network(prefix) for prefix in gateway["routes"]):
                return gateway["name"]
        for name, addrs in self.dns_resources.items():
            if address in addrs:
                return name
        if port in (None, 53):
            for name, state in self.states.items():
                if address in state.get("dns_servers", []):
                    return name
        return None

    def fake_dial_tcp(self, address, port, interface):
        self.tcp_calls.append((address, port, interface))
        return socket.create_connection(("127.0.0.1", self.echo_port), timeout=5)

    def fake_open_udp(self, interface):
        self.udp_calls.append(interface)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        return sock

    def test_tcp_connect_routes_by_gateway_and_follows_utun_reconnect(self):
        sock, code, _, _ = socks5_request(
            self.proxy.port, CMD_CONNECT, ATYP_IPV4, "192.168.10.10", 22
        )
        with sock:
            self.assertEqual(code, REP_SUCCEEDED)
            sock.sendall(b"hello-a")
            self.assertEqual(sock.recv(1024), b"echo:hello-a")
        self.assertEqual(self.tcp_calls[-1], ("192.168.10.10", 22, "utun80"))

        # Simulate gateway 'a' reconnecting on a new utun interface without restarting the proxy.
        self.states["a"]["interface"] = "utun91"
        sock, code, _, _ = socks5_request(
            self.proxy.port, CMD_CONNECT, ATYP_IPV4, "192.168.10.11", 22
        )
        with sock:
            self.assertEqual(code, REP_SUCCEEDED)
            sock.sendall(b"after-reconnect")
            self.assertEqual(sock.recv(1024), b"echo:after-reconnect")
        self.assertEqual(self.tcp_calls[-1], ("192.168.10.11", 22, "utun91"))

    def test_tcp_connect_resolves_owned_domain_via_relay_and_tracks_resource(self):
        sock, code, _, _ = socks5_request(
            self.proxy.port, CMD_CONNECT, ATYP_DOMAIN, "erp.corp.example", 80
        )
        with sock:
            self.assertEqual(code, REP_SUCCEEDED)
            sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
            self.assertEqual(sock.recv(1024), b"echo:GET / HTTP/1.0\r\n\r\n")
        self.assertEqual(self.tcp_calls[-1], ("192.168.99.53", 80, "utun81"))
        self.assertIn("192.168.99.53", self.dns_resources["b"])

        # Subsequent direct IPv4 connection to the DNS-derived host also routes via gateway b.
        sock, code, _, _ = socks5_request(
            self.proxy.port, CMD_CONNECT, ATYP_IPV4, "192.168.99.53", 80
        )
        with sock:
            self.assertEqual(code, REP_SUCCEEDED)
            sock.sendall(b"direct-ip")
            self.assertEqual(sock.recv(1024), b"echo:direct-ip")
        self.assertEqual(self.tcp_calls[-1], ("192.168.99.53", 80, "utun81"))

    def test_refuses_unowned_public_and_fake_ip_and_disconnected_gateways(self):
        for atyp, host in (
            (ATYP_IPV4, "1.1.1.1"),
            (ATYP_IPV4, "198.18.3.132"),
            (ATYP_DOMAIN, "public.example"),
            (ATYP_DOMAIN, "1.1.1.1"),
        ):
            sock, code, _, _ = socks5_request(self.proxy.port, CMD_CONNECT, atyp, host, 443)
            sock.close()
            self.assertEqual(code, REP_NOT_ALLOWED)
        self.assertFalse(self.tcp_calls)

        self.states["a"]["state"] = "disconnected"
        sock, code, _, _ = socks5_request(
            self.proxy.port, CMD_CONNECT, ATYP_IPV4, "192.168.10.10", 22
        )
        sock.close()
        self.assertEqual(code, REP_NETWORK_UNREACHABLE)

        sock, code, _, _ = socks5_request(self.proxy.port, 0x02, ATYP_IPV4, "192.168.10.10", 22)
        sock.close()
        self.assertEqual(code, REP_COMMAND_NOT_SUPPORTED)

        sock, code, _, _ = socks5_request(self.proxy.port, CMD_CONNECT, 0x04, "::1", 22)
        sock.close()
        self.assertEqual(code, REP_ADDRESS_TYPE_NOT_SUPPORTED)

    def test_ignores_dns_additional_glue_and_handles_invalid_long_label(self):
        # DNS referral with 0 Answer records and 1 Additional glue A record must not be dialed.
        def referral_only(packet, server, interface, **kwargs):
            response = packet[:2] + b"\x81\x80\0\x01\0\x00\0\x00\0\x01" + packet[12:]
            return (
                response
                + b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04"
                + socket.inet_aton("192.168.99.99")
            )

        self.relay.upstream = referral_only
        sock, code, _, _ = socks5_request(
            self.proxy.port, CMD_CONNECT, ATYP_DOMAIN, "erp.corp.example", 80
        )
        sock.close()
        self.assertEqual(code, REP_HOST_UNREACHABLE)
        self.assertFalse(self.tcp_calls)

        # Owned suffix with >63-byte label must fail cleanly without crashing the handler thread.
        bad_domain = ("a" * 64) + ".erp.corp.example"
        sock, code, _, _ = socks5_request(self.proxy.port, CMD_CONNECT, ATYP_DOMAIN, bad_domain, 80)
        sock.close()
        self.assertEqual(code, REP_HOST_UNREACHABLE)

    def test_gateway_dns_server_only_allowed_on_port_53_outside_routes(self):
        self.states["b"]["dns_servers"] = ["10.20.30.53"]
        sock, code, _, _ = socks5_request(
            self.proxy.port, CMD_CONNECT, ATYP_IPV4, "10.20.30.53", 80
        )
        sock.close()
        self.assertEqual(code, REP_NOT_ALLOWED)
        sock, code, _, _ = socks5_request(
            self.proxy.port, CMD_CONNECT, ATYP_IPV4, "10.20.30.53", 53
        )
        sock.close()
        self.assertEqual(code, REP_SUCCEEDED)
        self.assertEqual(self.tcp_calls[-1], ("10.20.30.53", 53, "utun81"))

    def test_udp_associate_forwards_owned_and_drops_unowned(self):
        udp_target = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_target.bind(("127.0.0.1", 0))
        target_port = udp_target.getsockname()[1]

        def udp_echo():
            udp_target.settimeout(3)
            try:
                data, peer = udp_target.recvfrom(4096)
                udp_target.sendto(b"pong:" + data, peer)
            except OSError:
                pass

        echo_thread = threading.Thread(target=udp_echo, daemon=True)
        echo_thread.start()

        # Override proxy's udp_opener with a loopback redirector to udp_target for testing.
        original_open_udp = self.proxy.udp_opener

        class RedirectUDP:
            def __init__(self, real_sock):
                self._sock = real_sock

            def fileno(self):
                return self._sock.fileno()

            def sendto(self, data, addr):
                return self._sock.sendto(data, ("127.0.0.1", target_port))

            def recvfrom(self, size):
                return self._sock.recvfrom(size)

            def close(self):
                self._sock.close()

        self.proxy.udp_opener = lambda iface: RedirectUDP(original_open_udp(iface))

        control, code, bound_host, bound_port = socks5_request(
            self.proxy.port, CMD_UDP_ASSOCIATE, ATYP_IPV4, "0.0.0.0", 0
        )
        try:
            self.assertEqual(code, REP_SUCCEEDED)
            self.assertEqual(bound_host, "127.0.0.1")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client_udp:
                client_udp.settimeout(3)
                # Unowned public destination must be dropped silently.
                client_udp.sendto(
                    build_udp_datagram("1.1.1.1", 53, b"blocked"),
                    (bound_host, bound_port),
                )
                # Owned private destination must be forwarded through gateway a's interface.
                client_udp.sendto(
                    build_udp_datagram("192.168.10.53", 53, b"ping"),
                    (bound_host, bound_port),
                )
                reply, _ = client_udp.recvfrom(4096)
                parsed = parse_udp_datagram(reply)
                self.assertIsNotNone(parsed)
                self.assertEqual(parsed[3], b"pong:ping")
                self.assertEqual(self.udp_calls, ["utun80"])
        finally:
            control.close()
            echo_thread.join(timeout=3)
            udp_target.close()


@unittest.skipUnless(sys.platform == "darwin", "macOS hook integration")
class DaemonWithProxyIntegration(unittest.TestCase):
    def test_daemon_exposes_dns_port_and_loopback_proxy_in_status(self):
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s1,
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2,
        ):
            s1.bind(("127.0.0.1", 0))
            s2.bind(("127.0.0.1", 0))
            dns_port = s1.getsockname()[1]
            proxy_port = s2.getsockname()[1]

        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            fake = directory / "openconnect"
            fake.write_text(
                "#!"
                + sys.executable
                + "\n"
                + """import os,subprocess,sys,time
assert sys.stdin.readline().strip() == "synthetic-cookie"
script = next(arg.split("=",1)[1] for arg in sys.argv if arg.startswith("--script="))
env = dict(os.environ, reason="connect", TUNDEV="utun80", INTERNAL_IP4_ADDRESS="172.16.0.2", INTERNAL_IP4_DNS="192.168.1.53")
assert subprocess.run(script, shell=True, env=env).returncode == 0
while True: time.sleep(1)
"""
            )
            fake.chmod(0o700)
            daemon = Daemon.__new__(Daemon)
            daemon.config = load(ROOT / "examples/config.json")
            daemon.config["gateways"] = [daemon.config["gateways"][1]]
            daemon.config["dns_port"] = dns_port
            daemon.config["proxy_port"] = proxy_port
            daemon.uid = os.getuid()
            daemon.directory = directory
            daemon.socket_path = directory / "control.sock"
            daemon.server = socket.socket(socket.AF_UNIX)
            daemon.server.bind(str(daemon.socket_path))
            daemon.server.listen()
            daemon.executable = str(ROOT / "dual_vpn_router/runner.py")
            daemon.binary = str(fake)
            daemon.sessions = {
                "b": {
                    "COOKIE": "synthetic-cookie",
                    "FINGERPRINT": "sha256:" + "a" * 64,
                    "CONNECT_URL": "https://vpn-b.example.invalid:4443",
                }
            }
            daemon.previous_services, daemon.replaced_services = [], []
            daemon.children, daemon.retry = {}, {}
            daemon.states = {"b": {"state": "starting"}}
            daemon.stop, daemon.started = False, time.time()
            daemon.network_lock = threading.RLock()
            daemon.network = Network(
                directory,
                daemon.uid,
                lambda args, check=True: SimpleNamespace(
                    returncode=0, stdout="interface: utun80\n"
                ),
                directory / "resolver",
            )
            daemon.relay = Relay(
                daemon.config["gateways"],
                daemon.gateway_state,
                upstream=make_dns_answer("192.168.99.53"),
                on_response=daemon.dns_response,
                port=dns_port,
            )
            echo_port, close_echo = start_tcp_echo_server()
            dialed = []
            daemon.proxy = EgressProxy(
                daemon.config["gateways"],
                daemon.gateway_state,
                daemon.ip_owner,
                EgressProxy.resolver_from_relay(daemon.relay),
                port=proxy_port,
                tcp_dialer=lambda addr, port, iface: (
                    dialed.append((addr, port, iface)),
                    socket.create_connection(("127.0.0.1", echo_port), timeout=5),
                )[1],
            )
            daemon.lock = (directory / "lock").open("a")
            outcomes = []
            with patch("signal.signal"):
                thread = threading.Thread(target=lambda: outcomes.append(daemon.run()), daemon=True)
                thread.start()
                try:
                    deadline = time.monotonic() + 8
                    while (
                        time.monotonic() < deadline and daemon.states["b"]["state"] != "connected"
                    ):
                        time.sleep(0.05)
                    self.assertEqual(daemon.states["b"]["state"], "connected")
                    status_data = json.loads((directory / "status.json").read_text())
                    self.assertEqual(status_data["dns_port"], dns_port)
                    self.assertEqual(
                        status_data["proxy"],
                        {"type": "socks5", "host": "127.0.0.1", "port": proxy_port},
                    )
                    sock, code, _, _ = socks5_request(
                        proxy_port, CMD_CONNECT, ATYP_DOMAIN, "erp.corp.example", 80
                    )
                    with sock:
                        self.assertEqual(code, REP_SUCCEEDED)
                        sock.sendall(b"ok")
                        self.assertEqual(sock.recv(1024), b"echo:ok")
                    self.assertEqual(dialed, [("192.168.99.53", 80, "utun80")])
                    request(daemon.socket_path, {"op": "down"})
                    thread.join(timeout=12)
                    self.assertEqual(outcomes, [0])
                finally:
                    daemon.stop = True
                    thread.join(timeout=12)
                    close_echo()


if __name__ == "__main__":
    unittest.main()
