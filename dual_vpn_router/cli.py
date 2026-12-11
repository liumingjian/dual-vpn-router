import argparse
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from .auth import authenticate, presented_key, resolve_gateway
from .config import DEFAULT_CONFIG, load, save
from .network import atomic_json
from .runtime import Daemon, hook, recover, request, runtime_dir
from .startup import detach_output, launch_worker, redact


def executable():
    # Module execution also supports installed console entry points and hook subprocesses.
    return str(Path(__file__).with_name("runner.py"))


def root_command(*args):
    return ["sudo", "-n", sys.executable, executable(), *args]


def sudo_validate():
    if subprocess.run(["sudo", "-v"]).returncode:
        raise RuntimeError("Administrator authorization was not granted.")


def status(uid=None):
    path = runtime_dir(os.getuid() if uid is None else uid) / "status.json"
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {"state": "stopped", "gateways": {}}
    if data.get("state") not in ("stopped", "error"):
        try:
            os.kill(data["pid"], 0)
        except ProcessLookupError:
            data.update(
                state="interrupted",
                error="The controller stopped unexpectedly; run dvr down for recovery.",
            )
        except PermissionError:
            pass
    return data


def mapping(values):
    result = {}
    for value in values:
        name, sep, field = value.partition("=")
        if not sep or not field:
            raise ValueError("Use NAME=VALUE for gateway options.")
        result.setdefault(name, []).append(field)
    return result


def init(args):
    gateways = mapping(args.gateway)
    routes, domains, usernames = (
        mapping(args.route),
        mapping(args.domain),
        mapping(args.username),
    )
    tcp, http = mapping(args.tcp), mapping(args.http)
    if not gateways:
        if not sys.stdin.isatty():
            raise ValueError("Use --gateway, --route and --domain, or run init in a terminal.")
        for name in ("a", "b"):
            gateways[name] = [input(f"Gateway {name} HTTPS URL: ").strip()]
            routes[name] = (
                input(f"Gateway {name} resource CIDRs (comma separated): ").strip().split(",")
            )
            domains[name] = [
                d.strip().lower()
                for d in input(
                    f"Gateway {name} private DNS domains (comma separated, may be empty): "
                ).split(",")
                if d.strip()
            ]
            usernames[name] = [input(f"Gateway {name} username (may be empty): ").strip()]
    if any(
        name not in gateways
        for source in (routes, domains, usernames, tcp, http)
        for name in source
    ):
        raise ValueError("An option refers to an undefined gateway.")
    config = {"gateways": []}
    if args.dns_port is not None:
        config["dns_port"] = args.dns_port
    if args.proxy_port is not None:
        config["proxy_port"] = args.proxy_port
    for name, urls in gateways.items():
        if len(urls) != 1 or len(usernames.get(name, [])) > 1:
            raise ValueError("Specify one URL and username per gateway.")
        probes = []
        for address in tcp.get(name, []):
            host, _, port = address.rpartition(":")
            probes.append({"kind": "tcp", "host": host, "port": int(port)})
        probes += [{"kind": "http", "url": url} for url in http.get(name, [])]
        config["gateways"].append(
            {
                "name": name,
                "url": urls[0],
                "routes": routes.get(name, []),
                "domains": domains.get(name, []),
                "username": usernames.get(name, [""])[0],
                "trust": "presented" if args.trust_presented else "system",
                "keychain": True,
                "probes": probes,
            }
        )
    save(args.config, config)
    print(f"Created {args.config}. No password was requested or stored.")


def _extract_host(value):
    value = (value or "").strip()
    if not value:
        return ""
    if "://" in value:
        return (urlsplit(value).hostname or "").lower()
    host = value.split("/", 1)[0]
    if ":" in host and host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.lower()


def anyconnect_services(list_output=None):
    if list_output is None:
        listing = subprocess.run(
            ["/usr/sbin/scutil", "--nc", "list"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        list_output = getattr(listing, "stdout", "") or ""
        if listing.returncode != 0 or not list_output:
            return []
    services = []
    for line in list_output.splitlines():
        match = re.search(
            r"\(([^)]+)\)\s+([A-F0-9-]{36})\s+.*com\.cisco\.anyconnect[^\"]*\"([^\"]*)\"",
            line,
        )
        if not match:
            continue
        state, service_id, name = match[1], match[2], match[3]
        detail = subprocess.run(
            ["/usr/sbin/scutil", "--nc", "show", service_id],
            capture_output=True,
            text=True,
            timeout=15,
        )
        show_out = getattr(detail, "stdout", "") or ""
        remote_match = re.search(r"^\s*RemoteAddress\s*:\s*(\S+)", show_out, re.MULTILINE)
        services.append(
            {
                "id": service_id,
                "name": name,
                "status": state,
                "remote_address": remote_match[1] if remote_match else None,
            }
        )
    return services


def parse_netstat_prefix(destination):
    if not destination or destination in ("default", "Destination"):
        return None
    if "/" in destination:
        addr, sep, prefixlen = destination.partition("/")
        if not sep or not prefixlen.isdigit():
            return None
        parts = addr.split(".")
        if not 1 <= len(parts) <= 4 or not all(p.isdigit() for p in parts):
            return None
        padded = ".".join(parts + ["0"] * (4 - len(parts)))
        try:
            return str(ipaddress.IPv4Network(f"{padded}/{prefixlen}", strict=False))
        except ValueError:
            return None
    parts = destination.split(".")
    if 1 <= len(parts) <= 4 and all(p.isdigit() for p in parts):
        prefixlen = len(parts) * 8
        padded = ".".join(parts + ["0"] * (4 - len(parts)))
        try:
            return str(ipaddress.IPv4Network(f"{padded}/{prefixlen}", strict=True))
        except ValueError:
            return None
    return None


def existing_routes(netstat_output=None):
    if netstat_output is None:
        result = subprocess.run(
            ["/usr/sbin/netstat", "-rn", "-f", "inet"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        netstat_output = getattr(result, "stdout", "") or ""
    routes = {}
    for line in netstat_output.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        destination, _, flags, interface = fields[0], fields[1], fields[2], fields[3]
        if "I" in flags:
            continue
        prefix = parse_netstat_prefix(destination)
        if prefix:
            routes.setdefault(prefix, set()).add(interface)
    return routes


def route_interface(address):
    result = subprocess.run(
        ["/sbin/route", "-n", "get", address],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if result.returncode != 0:
        return None
    stdout = getattr(result, "stdout", "") or ""
    match = re.search(r"^\s*interface:\s*(\S+)", stdout, re.MULTILINE)
    return match[1] if match else None


def proxy_env_warnings(config, environ=None):
    env = os.environ if environ is None else environ
    active_proxies = [
        key
        for key in (
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        )
        if env.get(key)
    ]
    if not active_proxies or config.get("proxy_port"):
        return []
    raw_no_proxy = env.get("NO_PROXY") or env.get("no_proxy") or ""
    entries = [item.strip().lower() for item in raw_no_proxy.split(",") if item.strip()]
    if "*" in entries:
        return []

    def covered(domain):
        for item in entries:
            normalized = item.lstrip(".")
            if domain == normalized or domain.endswith("." + normalized):
                return True
        return False

    uncovered = [
        domain
        for gateway in config.get("gateways", [])
        for domain in gateway.get("domains", [])
        if not covered(domain)
    ]
    if not uncovered:
        return []
    return [
        "Shell proxy environment variables are active ("
        + ", ".join(active_proxies)
        + ") without NO_PROXY coverage for: "
        + ", ".join(uncovered)
        + ". Either add them to NO_PROXY or enable proxy_port so local proxy tools route private traffic through dvr."
    ]


def snapshot(path):
    services_output = subprocess.run(
        ["/usr/sbin/scutil", "--nc", "list"], capture_output=True, text=True, timeout=15
    ).stdout
    data = {
        "timestamp": time.time(),
        "services": services_output,
        "anyconnect_services": anyconnect_services(services_output),
        "routes": subprocess.run(
            ["/usr/sbin/netstat", "-rn", "-f", "inet"],
            capture_output=True,
            text=True,
            timeout=15,
        ).stdout,
        "dns": subprocess.run(
            ["/usr/sbin/scutil", "--dns"], capture_output=True, text=True, timeout=15
        ).stdout,
    }
    data["resolver_files"] = {
        str(resolver): {"content": resolver.read_text(), "mode": resolver.stat().st_mode & 0o777}
        for resolver in Path("/etc/resolver").glob("*")
        if resolver.is_file() and not resolver.is_symlink() and resolver.stat().st_size < 65536
    }
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    save_snapshot = path.with_name(path.stem + f"-{time.time_ns()}" + path.suffix)
    atomic_json(save_snapshot, data)
    return save_snapshot


def connected_anyconnect():
    return [service["id"] for service in anyconnect_services() if service["status"] == "Connected"]


def up(args, config):
    binary = shutil.which("openconnect")
    if not binary:
        raise RuntimeError("Install OpenConnect first: brew install openconnect")
    current = status()
    if current["state"] == "interrupted":
        raise RuntimeError(current["error"])
    active = current["state"] in ("running", "starting")
    if active:
        targets = [
            g
            for g in config["gateways"]
            if current["gateways"].get(g["name"], {}).get("state") == "authentication_required"
        ]
        if not targets:
            print(json.dumps(current, indent=2))
            return
    else:
        targets = config["gateways"]
    previous = connected_anyconnect() if not active else []
    if previous and not args.replace_anyconnect:
        raise RuntimeError(
            "AnyConnect is connected. Use up --replace-anyconnect to replace it during validation."
        )
    sudo_validate()
    baseline = snapshot(Path.home() / ".local/state/dual-vpn-router/baseline.json")
    print(f"Network snapshot: {baseline}")
    sessions = {g["name"]: authenticate(binary, g) for g in targets}
    sudo_validate()
    payload = {
        "uid": os.getuid(),
        "config": config,
        "sessions": sessions,
        "binary": binary,
        "previous_services": previous,
    }
    if active:
        result = subprocess.run(
            root_command("_resume", "--uid", str(os.getuid())),
            input=json.dumps(payload),
            text=True,
        )
        if result.returncode:
            raise RuntimeError("Could not resume authentication-required sessions.")
    else:
        process = subprocess.Popen(
            root_command("_launch"),
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        process.stdin.write(json.dumps(payload).encode())
        process.stdin.close()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            observed = status()
            if observed.get("started", 0) > payload.get("requested", baseline.stat().st_mtime):
                if observed["state"] == "error":
                    raise RuntimeError(observed.get("error", "Startup failed."))
                if observed["state"] == "running":
                    break
            if process.poll() not in (None, 0):
                detail = process.stderr.read(8192).decode(errors="replace").strip()
                detail = redact(detail, sessions)
                process.stderr.close()
                raise RuntimeError(
                    "Controller could not start: "
                    + (detail or f"launcher exit {process.returncode}")
                )
            time.sleep(0.2)
        else:
            raise RuntimeError(
                "Controller startup timed out. Inspect dvr status, then use dvr down if needed."
            )
        code = process.wait(timeout=5)
        detail = process.stderr.read(8192).decode(errors="replace").strip()
        process.stderr.close()
        if code:
            raise RuntimeError("Controller launcher failed: " + redact(detail, sessions))
    print(
        "Controller started. Run dvr status to check each tunnel and dvr doctor --probe to verify resources."
    )


def down(args):
    sudo_validate()
    result = subprocess.run(root_command("_down", "--uid", str(os.getuid())))
    if result.returncode:
        raise RuntimeError("Shutdown or recovery failed; inspect dvr status.")
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        current = status()
        if current["state"] in ("stopped", "error"):
            print(json.dumps(current, indent=2))
            if current.get("error"):
                raise RuntimeError("Shutdown needs attention; see the status error.")
            return
        time.sleep(0.2)
    raise RuntimeError("Shutdown is still pending; inspect dvr status.")


def probe_resource(probe):
    if probe["kind"] == "tcp":
        with socket.create_connection((probe["host"], int(probe["port"])), timeout=5):
            return {"ok": True, "kind": "tcp"}
    # Use the system resolver and bypass application/environment proxies.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(
            urllib.request.Request(probe["url"], method="HEAD"), timeout=8
        ) as response:
            return {
                "ok": 200 <= response.status < 400,
                "kind": "http",
                "http_status": response.status,
            }
    except urllib.error.HTTPError as exc:
        return {"ok": False, "kind": "http", "http_status": exc.code}


def doctor(args, config):
    checks = []
    controller = status()

    def add(name, ok, detail):
        checks.append({"check": name, "ok": ok, "detail": detail})

    add("platform", platform.system() == "Darwin", platform.system())
    binary = shutil.which("openconnect")
    add("openconnect", bool(binary), binary or "Install with brew install openconnect")
    authorized = controller["state"] in ("running", "starting")
    cached = subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
    add(
        "administrator",
        authorized or cached,
        "The running controller already holds network-management privileges."
        if authorized
        else "Starting network management needs local sudo authorization; doctor does not request it.",
    )
    routes_table = existing_routes() if config.get("gateways") else {}
    proxy_port = config.get("proxy_port")
    if proxy_port is not None:
        reachable = False
        try:
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=2):
                reachable = True
        except OSError:
            reachable = False
        if authorized:
            managed_port = (controller.get("proxy") or {}).get("port")
            ok = managed_port == proxy_port and reachable
            if managed_port != proxy_port:
                detail = (
                    f"controller status does not advertise proxy on 127.0.0.1:{proxy_port}"
                    " (restart dvr to apply proxy_port)"
                )
            elif reachable:
                detail = f"127.0.0.1:{proxy_port} listening"
            else:
                detail = f"127.0.0.1:{proxy_port} not reachable"
            add("egress_proxy", ok, detail)
        else:
            add(
                "egress_proxy",
                not reachable,
                f"127.0.0.1:{proxy_port} already in use"
                if reachable
                else f"127.0.0.1:{proxy_port} available",
            )
    for gateway in config["gateways"]:
        name = gateway["name"]
        gateway_state = controller.get("gateways", {}).get(name, {})
        managed_iface = (
            gateway_state.get("interface")
            if authorized and gateway_state.get("state") == "connected"
            else None
        )
        for prefix in gateway.get("routes", []):
            normalized = str(ipaddress.IPv4Network(prefix))
            if managed_iface:
                actual = route_interface(str(ipaddress.IPv4Network(normalized).network_address))
                add(
                    f"{name}:route:{normalized}",
                    actual == managed_iface,
                    f"via {actual} (managed)"
                    if actual == managed_iface
                    else f"routes via {actual} instead of managed {managed_iface}"
                    if actual
                    else "route not found",
                )
            else:
                conflicts = routes_table.get(normalized, set())
                add(
                    f"{name}:route:{normalized}",
                    not conflicts,
                    "existing route on " + ", ".join(sorted(conflicts))
                    if conflicts
                    else "available",
                )
        for domain in gateway.get("domains", []):
            path = Path("/etc/resolver") / domain
            existing = path.exists()
            owned = existing and path.read_text().startswith(
                f"# dual-vpn-router uid={os.getuid()}\n"
            )
            add(
                name + ":resolver:" + domain,
                not existing or owned or gateway.get("replace_resolvers", False),
                "owned"
                if owned
                else "will back up and restore existing resolver"
                if existing and gateway.get("replace_resolvers", False)
                else "existing conflict"
                if existing
                else "available",
            )
        if args.probe:
            url = urlsplit(gateway["url"])
            gateway_ip = None
            try:
                gateway_ip = resolve_gateway(url.hostname)
                add(name + ":gateway_dns", True, gateway_ip)
            except RuntimeError as exc:
                add(name + ":gateway_dns", False, str(exc))
            except OSError as exc:
                add(name + ":gateway_dns", False, type(exc).__name__)
            if gateway_ip is not None:
                gw_iface = route_interface(gateway_ip)
                if gw_iface and gw_iface.startswith("utun"):
                    add(
                        name + ":gateway_route",
                        False,
                        f"Gateway {gateway_ip} routes via {gw_iface}; exclude it from local TUN/proxy routes so VPN traffic uses the physical interface.",
                    )
                else:
                    add(
                        name + ":gateway_route",
                        True,
                        f"{gateway_ip} via {gw_iface}" if gw_iface else gateway_ip,
                    )
                try:
                    if gateway.get("trust", "system") == "presented":
                        presented_key(gateway["url"], address=gateway_ip)
                    else:
                        with socket.create_connection(
                            (gateway_ip, url.port or 443), timeout=5
                        ) as sock:
                            with ssl.create_default_context().wrap_socket(
                                sock, server_hostname=url.hostname
                            ):
                                pass
                    add(
                        name + ":gateway_tls",
                        True,
                        "Handshake succeeded using configured trust policy; not authenticated.",
                    )
                except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                    add(name + ":gateway_tls", False, type(exc).__name__)
            for index, probe in enumerate(gateway.get("probes", [])):
                try:
                    result = probe_resource(probe)
                    add(f"{name}:resource:{index}", result["ok"], result)
                except (OSError, urllib.error.URLError) as exc:
                    add(f"{name}:resource:{index}", False, type(exc).__name__)
            if not gateway.get("probes"):
                add(
                    name + ":resources",
                    False,
                    "No representative service probe is configured; application access remains unverified.",
                )
    warnings = proxy_env_warnings(config)
    services = anyconnect_services()
    for service in services:
        name_host = _extract_host(service["name"])
        remote_host = _extract_host(service.get("remote_address") or "")
        if name_host and remote_host and "." in name_host and name_host != remote_host:
            warnings.append(
                f"AnyConnect service {service['name']!r} ({service['status']}) actually connects to RemoteAddress {service['remote_address']!r}."
            )
    result = {"checks": checks, "controller": controller}
    if warnings:
        result["warnings"] = warnings
    if services:
        result["anyconnect"] = services
    if args.snapshot:
        result["snapshot"] = str(snapshot(args.snapshot))
    print(json.dumps(result, indent=2))
    return 0 if all(check["ok"] for check in checks) else 1


def parser():
    p = argparse.ArgumentParser(
        description="Coordinate macOS OpenConnect tunnels, routes and split DNS."
    )
    p.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    sub = p.add_subparsers(dest="command", required=True, metavar="{init,up,down,status,doctor}")
    init_p = sub.add_parser("init", help="Create non-secret local configuration")
    for name in ("gateway", "route", "domain", "username", "tcp", "http"):
        init_p.add_argument("--" + name, action="append", default=[], metavar="NAME=VALUE")
    init_p.add_argument("--trust-presented", action="store_true")
    init_p.add_argument("--dns-port", type=int, default=None)
    init_p.add_argument("--proxy-port", type=int, default=None)
    up_p = sub.add_parser("up", help="Authenticate locally and start background management")
    up_p.add_argument("--replace-anyconnect", action="store_true")
    sub.add_parser("down", help="Stop managed sessions and recover owned network state")
    sub.add_parser("status", help="Report controller and tunnel states")
    doctor_p = sub.add_parser(
        "doctor",
        help="Read-only diagnostics; never authenticates or changes network settings",
    )
    doctor_p.add_argument(
        "--probe", action="store_true", help="Test gateway TLS and configured resources"
    )
    doctor_p.add_argument("--snapshot", type=Path)
    sub.add_parser("_launch", help=argparse.SUPPRESS)
    sub.add_parser("_daemon", help=argparse.SUPPRESS)
    for name in ("_resume", "_down"):
        sub.add_parser(name, help=argparse.SUPPRESS).add_argument("--uid", type=int, required=True)
    hook_p = sub.add_parser("_hook", help=argparse.SUPPRESS)
    hook_p.add_argument("--socket", required=True)
    hook_p.add_argument("--gateway", required=True)
    sub._choices_actions = [
        action for action in sub._choices_actions if not action.dest.startswith("_")
    ]
    return p


def main():
    args = parser().parse_args()
    try:
        if args.command == "init":
            return init(args)
        if args.command == "status":
            print(json.dumps(status(), indent=2))
            return
        if platform.system() != "Darwin":
            raise RuntimeError("Network management currently supports macOS only.")
        if args.command == "_hook":
            return hook(args.socket, args.gateway)
        if args.command.startswith("_"):
            if os.geteuid() != 0:
                raise RuntimeError("This internal command requires sudo.")
            if args.command == "_launch":
                launch_worker(json.load(sys.stdin), executable())
                # The detached worker is deliberately reparented; do not wait for its lifetime.
                os._exit(0)
            if args.command == "_daemon":
                daemon = Daemon(json.load(sys.stdin), executable())
                print(json.dumps({"ready": True}), flush=True)
                detach_output()
                return sys.exit(daemon.run())
            if args.uid <= 0 or int(os.environ.get("SUDO_UID", "-1")) != args.uid:
                raise RuntimeError("Control UID must match the invoking sudo user.")
            path = runtime_dir(args.uid) / "control.sock"
            if args.command == "_resume":
                payload = json.load(sys.stdin)
                request(path, {"op": "resume", "sessions": payload["sessions"]})
            else:
                try:
                    request(path, {"op": "down"})
                except (FileNotFoundError, ConnectionRefusedError):
                    recover(args.uid)
            return
        if args.command == "down":
            return down(args)
        config = load(args.config)
        if args.command == "up":
            return up(args, config)
        return sys.exit(doctor(args, config))
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"dvr: {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        sys.exit(130)
