"""Loopback-only SOCKS5 egress proxy bound dynamically to active VPN utun interfaces."""

import ipaddress
import select
import socket
import socketserver
import struct
import threading

from .auth import is_fake_ip
from .dns import answer_addresses, bind_interface, build_query, receive_exact
from .dns import owner as dns_owner

SOCKS5_VERSION = 5
METHOD_NO_AUTH = 0x00
METHOD_NO_ACCEPTABLE = 0xFF

CMD_CONNECT = 0x01
CMD_UDP_ASSOCIATE = 0x03

ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REP_SUCCEEDED = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_NETWORK_UNREACHABLE = 0x03
REP_HOST_UNREACHABLE = 0x04
REP_CONNECTION_REFUSED = 0x05
REP_COMMAND_NOT_SUPPORTED = 0x07
REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08

RFC1918 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


class ProxyError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def is_private_resource_ip(address):
    if is_fake_ip(address):
        return False
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return any(ip in network for network in RFC1918)


def dial_tcp(address, port, interface, timeout=10, bind=True):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        if bind:
            bind_interface(sock, interface)
        sock.connect((address, port))
        sock.settimeout(None)
        return sock
    except BaseException:
        sock.close()
        raise


def open_udp(interface, bind=True):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if bind:
            bind_interface(sock, interface)
        sock.bind(("0.0.0.0", 0))
        return sock
    except BaseException:
        sock.close()
        raise


def recv_exact(sock, count):
    return receive_exact(sock, count)


def pack_ipv4_addr(address, port):
    return bytes([ATYP_IPV4]) + socket.inet_aton(address) + struct.pack("!H", port)


def send_reply(sock, code, address="0.0.0.0", port=0):
    sock.sendall(bytes([SOCKS5_VERSION, code, 0x00]) + pack_ipv4_addr(address, port))


def read_target(sock):
    header = recv_exact(sock, 4)
    version, command, _, atyp = header
    if version != SOCKS5_VERSION:
        raise ProxyError(REP_GENERAL_FAILURE, "Unsupported SOCKS version.")
    if atyp == ATYP_IPV4:
        host = socket.inet_ntoa(recv_exact(sock, 4))
    elif atyp == ATYP_DOMAIN:
        length = recv_exact(sock, 1)[0]
        if length == 0:
            raise ProxyError(REP_GENERAL_FAILURE, "Empty target hostname.")
        host = recv_exact(sock, length).decode("ascii")
    elif atyp == ATYP_IPV6:
        recv_exact(sock, 18)
        raise ProxyError(REP_ADDRESS_TYPE_NOT_SUPPORTED, "IPv6 targets are not supported.")
    else:
        raise ProxyError(REP_ADDRESS_TYPE_NOT_SUPPORTED, "Unsupported SOCKS5 address type.")
    port = struct.unpack("!H", recv_exact(sock, 2))[0]
    return command, atyp, host, port


def parse_udp_datagram(packet):
    if len(packet) < 4:
        return None
    if packet[0] != 0 or packet[1] != 0 or packet[2] != 0:
        return None
    atyp = packet[3]
    offset = 4
    if atyp == ATYP_IPV4:
        if len(packet) < offset + 6:
            return None
        host = socket.inet_ntoa(packet[offset : offset + 4])
        offset += 4
    elif atyp == ATYP_DOMAIN:
        if len(packet) < offset + 1:
            return None
        length = packet[offset]
        offset += 1
        if length == 0 or len(packet) < offset + length + 2:
            return None
        try:
            host = packet[offset : offset + length].decode("ascii")
        except UnicodeDecodeError:
            return None
        offset += length
    else:
        return None
    port = struct.unpack("!H", packet[offset : offset + 2])[0]
    offset += 2
    return atyp, host, port, packet[offset:]


def build_udp_datagram(address, port, payload):
    return b"\x00\x00\x00" + pack_ipv4_addr(address, port) + payload


class EgressProxy:
    def __init__(
        self,
        gateways,
        state,
        ip_owner,
        resolve_domain,
        port=0,
        tcp_dialer=dial_tcp,
        udp_opener=open_udp,
    ):
        self.gateways = gateways
        self.state = state
        self.ip_owner = ip_owner
        self.resolve_domain = resolve_domain
        self.tcp_dialer = tcp_dialer
        self.udp_opener = udp_opener
        self._closing = threading.Event()
        self._clients_lock = threading.Lock()
        self._clients = set()
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                proxy._handle_client(self.request)

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True
            request_queue_size = 64

        self.server = Server(("127.0.0.1", port), Handler)
        self.port = self.server.server_address[1]

    @staticmethod
    def resolver_from_relay(relay):
        def resolve(domain):
            try:
                query = build_query(domain)
            except (ValueError, UnicodeError):
                return []
            response = relay.answer(query)
            if not response or (response[3] & 15) != 0:
                return []
            return answer_addresses(response, answers_only=True)

        return resolve

    def _owner_for_ip(self, address, port):
        try:
            return self.ip_owner(address, port)
        except TypeError:
            return self.ip_owner(address)

    def resolve_target(self, atyp, host, port=0):
        if atyp == ATYP_DOMAIN:
            domain = host.rstrip(".").lower()
            try:
                ipaddress.IPv4Address(domain)
            except ValueError:
                pass
            else:
                return self.resolve_target(ATYP_IPV4, domain, port)
            gateway_name = dns_owner(domain, self.gateways)
            if gateway_name is None:
                raise ProxyError(
                    REP_NOT_ALLOWED,
                    "Destination domain is not owned by any configured gateway.",
                )
            state = self.state(gateway_name)
            if state.get("state") != "connected" or not state.get("interface"):
                raise ProxyError(REP_NETWORK_UNREACHABLE, "Owning gateway is not connected.")
            candidates = []
            for address in self.resolve_domain(domain):
                if not is_private_resource_ip(address):
                    continue
                owner = self._owner_for_ip(address, port)
                if owner not in (None, gateway_name):
                    continue
                if address not in candidates:
                    candidates.append(address)
            state = self.state(gateway_name)
            if state.get("state") != "connected" or not state.get("interface"):
                raise ProxyError(REP_NETWORK_UNREACHABLE, "Owning gateway disconnected.")
            if not candidates:
                raise ProxyError(
                    REP_HOST_UNREACHABLE,
                    "Private DNS returned no reachable IPv4 resource address.",
                )
            return candidates[:4], state["interface"]

        if atyp == ATYP_IPV4:
            if not is_private_resource_ip(host):
                raise ProxyError(
                    REP_NOT_ALLOWED,
                    "Destination IP must be an owned private IPv4 address.",
                )
            gateway_name = self._owner_for_ip(host, port)
            if gateway_name is None:
                raise ProxyError(
                    REP_NOT_ALLOWED,
                    "Destination IP is not owned by any configured gateway.",
                )
            state = self.state(gateway_name)
            if state.get("state") != "connected" or not state.get("interface"):
                raise ProxyError(REP_NETWORK_UNREACHABLE, "Owning gateway is not connected.")
            return [host], state["interface"]

        raise ProxyError(REP_ADDRESS_TYPE_NOT_SUPPORTED, "Only IPv4 and domain targets work.")

    def _register(self, sock):
        with self._clients_lock:
            self._clients.add(sock)

    def _unregister(self, sock):
        with self._clients_lock:
            self._clients.discard(sock)

    def _handle_client(self, client):
        self._register(client)
        try:
            client.settimeout(10)
            greeting = recv_exact(client, 2)
            if greeting[0] != SOCKS5_VERSION or greeting[1] == 0:
                return
            methods = recv_exact(client, greeting[1])
            if METHOD_NO_AUTH not in methods:
                client.sendall(bytes([SOCKS5_VERSION, METHOD_NO_ACCEPTABLE]))
                return
            client.sendall(bytes([SOCKS5_VERSION, METHOD_NO_AUTH]))
            try:
                command, atyp, host, port = read_target(client)
            except ProxyError as exc:
                send_reply(client, exc.code)
                return
            if command == CMD_CONNECT:
                self._handle_connect(client, atyp, host, port)
            elif command == CMD_UDP_ASSOCIATE:
                self._handle_udp_associate(client, port)
            else:
                send_reply(client, REP_COMMAND_NOT_SUPPORTED)
        except (EOFError, OSError, UnicodeDecodeError):
            return
        finally:
            self._unregister(client)

    def _handle_connect(self, client, atyp, host, port):
        if not 1 <= port <= 65535:
            send_reply(client, REP_GENERAL_FAILURE)
            return
        try:
            addresses, interface = self.resolve_target(atyp, host, port)
        except ProxyError as exc:
            send_reply(client, exc.code)
            return
        upstream = None
        last_error = None
        for address in addresses:
            try:
                upstream = self.tcp_dialer(address, port, interface)
                break
            except OSError as exc:
                last_error = exc
        if upstream is None:
            code = (
                REP_CONNECTION_REFUSED
                if isinstance(last_error, ConnectionRefusedError)
                else REP_HOST_UNREACHABLE
            )
            send_reply(client, code)
            return
        try:
            bound_addr, bound_port = upstream.getsockname()[:2]
            send_reply(client, REP_SUCCEEDED, bound_addr, bound_port)
            client.settimeout(None)
            self._relay_tcp(client, upstream)
        finally:
            upstream.close()

    def _relay_tcp(self, client, upstream):
        sockets = [client, upstream]
        while sockets and not self._closing.is_set():
            try:
                readable, _, _ = select.select(sockets, [], [], 0.5)
            except (OSError, ValueError):
                return
            for source in readable:
                target = upstream if source is client else client
                try:
                    chunk = source.recv(65536)
                except OSError:
                    return
                if not chunk:
                    sockets.remove(source)
                    try:
                        target.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                try:
                    target.sendall(chunk)
                except OSError:
                    return

    def _handle_udp_associate(self, control, client_hint_port):
        client_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstreams = {}
        try:
            client_udp.bind(("127.0.0.1", 0))
            udp_port = client_udp.getsockname()[1]
            send_reply(control, REP_SUCCEEDED, "127.0.0.1", udp_port)
            control.settimeout(None)
            client_peer = ("127.0.0.1", client_hint_port) if client_hint_port else None
            while not self._closing.is_set():
                readers = [control, client_udp, *upstreams.values()]
                try:
                    readable, _, _ = select.select(readers, [], [], 0.5)
                except (OSError, ValueError):
                    break
                if control in readable:
                    try:
                        if not control.recv(1):
                            break
                    except OSError:
                        break
                if client_udp in readable:
                    try:
                        packet, peer = client_udp.recvfrom(65535)
                    except OSError:
                        break
                    if peer[0] != "127.0.0.1":
                        continue
                    if client_peer is None:
                        client_peer = peer
                    elif peer != client_peer:
                        continue
                    parsed = parse_udp_datagram(packet)
                    if parsed is None:
                        continue
                    atyp, host, port, payload = parsed
                    if not 1 <= port <= 65535:
                        continue
                    try:
                        addresses, interface = self.resolve_target(atyp, host, port)
                    except ProxyError:
                        continue
                    upstream = upstreams.get(interface)
                    if upstream is None:
                        try:
                            upstream = self.udp_opener(interface)
                        except OSError:
                            continue
                        upstreams[interface] = upstream
                    try:
                        upstream.sendto(payload, (addresses[0], port))
                    except OSError:
                        pass
                for upstream in list(upstreams.values()):
                    if upstream not in readable:
                        continue
                    try:
                        data, (src_ip, src_port) = upstream.recvfrom(65535)
                    except OSError:
                        continue
                    if client_peer is not None:
                        try:
                            client_udp.sendto(
                                build_udp_datagram(src_ip, src_port, data), client_peer
                            )
                        except OSError:
                            pass
        finally:
            client_udp.close()
            for upstream in upstreams.values():
                upstream.close()

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self._closing.set()
        self.server.shutdown()
        self.server.server_close()
        with self._clients_lock:
            clients = list(self._clients)
        for sock in clients:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
