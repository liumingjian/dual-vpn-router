import contextlib
import io
import json
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from dual_vpn_router.cli import (
    doctor,
    existing_routes,
    parse_netstat_prefix,
    proxy_env_warnings,
)

SAMPLE_CONFIG = {
    "gateways": [
        {
            "name": "a",
            "url": "https://vpn-a.example.invalid:4443",
            "routes": ["192.168.10.0/24"],
            "domains": ["erp.corp.example"],
            "trust": "presented",
            "probes": [],
        }
    ]
}


class Doctor(unittest.TestCase):
    def check(self, state):
        output = io.StringIO()
        with (
            patch("dual_vpn_router.cli.status", return_value={"state": state, "gateways": {}}),
            patch("dual_vpn_router.cli.platform.system", return_value="Darwin"),
            patch("dual_vpn_router.cli.shutil.which", return_value="/synthetic/openconnect"),
            patch("dual_vpn_router.cli.subprocess.run", return_value=SimpleNamespace(returncode=1)),
            contextlib.redirect_stdout(output),
        ):
            code = doctor(SimpleNamespace(probe=False, snapshot=None), {"gateways": []})
        return code, json.loads(output.getvalue())

    def test_running_controller_does_not_need_callers_sudo_timestamp(self):
        code, _ = self.check("running")
        self.assertEqual(code, 0)

    def test_stopped_controller_reports_missing_startup_authorization(self):
        code, _ = self.check("stopped")
        self.assertEqual(code, 1)

    def test_parse_netstat_prefix_handles_macos_shorthand(self):
        self.assertEqual(parse_netstat_prefix("10.20.30/24"), "10.20.30.0/24")
        self.assertEqual(parse_netstat_prefix("10.20/16"), "10.20.0.0/16")
        self.assertEqual(parse_netstat_prefix("10/8"), "10.0.0.0/8")
        self.assertEqual(parse_netstat_prefix("192.168.3"), "192.168.3.0/24")
        self.assertEqual(parse_netstat_prefix("172.16"), "172.16.0.0/16")
        self.assertEqual(parse_netstat_prefix("10"), "10.0.0.0/8")
        self.assertEqual(parse_netstat_prefix("192.168.10.53"), "192.168.10.53/32")
        self.assertIsNone(parse_netstat_prefix("default"))
        self.assertIsNone(parse_netstat_prefix("link#12"))

    def test_existing_routes_ignores_ifscope_entries(self):
        sample = "\n".join(
            [
                "Destination        Gateway            Flags        Netif Expire",
                "default            192.168.1.1        UGScg          en1",
                "192.168.10/24      link#20            UCS            utun8",
                "192.168.20.53      link#20            UHScI          utun8",
            ]
        )
        routes = existing_routes(sample)
        self.assertEqual(routes["192.168.10.0/24"], {"utun8"})
        self.assertNotIn("192.168.20.53/32", routes)

    def test_doctor_probe_flags_fake_ip_and_skips_tls(self):
        output = io.StringIO()
        status = {
            "state": "running",
            "gateways": {"a": {"state": "connected", "interface": "utun8"}},
        }
        with (
            patch("dual_vpn_router.cli.status", return_value=status),
            patch("dual_vpn_router.cli.platform.system", return_value="Darwin"),
            patch("dual_vpn_router.cli.shutil.which", return_value="/synthetic/openconnect"),
            patch("dual_vpn_router.cli.existing_routes", return_value={}),
            patch("dual_vpn_router.cli.route_interface", return_value="utun8"),
            patch("dual_vpn_router.cli.anyconnect_services", return_value=[]),
            patch("dual_vpn_router.cli.proxy_env_warnings", return_value=[]),
            patch("dual_vpn_router.auth.socket.gethostbyname", return_value="198.18.3.132"),
            patch("dual_vpn_router.cli.presented_key") as tls_mock,
            patch("dual_vpn_router.cli.subprocess.run", return_value=SimpleNamespace(returncode=0)),
            contextlib.redirect_stdout(output),
        ):
            code = doctor(SimpleNamespace(probe=True, snapshot=None), SAMPLE_CONFIG)
        self.assertEqual(code, 1)
        report = json.loads(output.getvalue())
        checks = {item["check"]: item for item in report["checks"]}
        self.assertFalse(checks["a:gateway_dns"]["ok"])
        self.assertIn("Fake-IP", checks["a:gateway_dns"]["detail"])
        self.assertNotIn("a:gateway_tls", checks)
        tls_mock.assert_not_called()

    def test_doctor_probe_flags_gateway_tun_loop(self):
        output = io.StringIO()
        status = {
            "state": "running",
            "gateways": {"a": {"state": "connected", "interface": "utun8"}},
        }

        def fake_route(ip):
            return "utun1500" if ip == "203.0.113.10" else "utun8"

        with (
            patch("dual_vpn_router.cli.status", return_value=status),
            patch("dual_vpn_router.cli.platform.system", return_value="Darwin"),
            patch("dual_vpn_router.cli.shutil.which", return_value="/synthetic/openconnect"),
            patch("dual_vpn_router.cli.existing_routes", return_value={}),
            patch("dual_vpn_router.cli.route_interface", side_effect=fake_route),
            patch("dual_vpn_router.cli.anyconnect_services", return_value=[]),
            patch("dual_vpn_router.cli.proxy_env_warnings", return_value=[]),
            patch("dual_vpn_router.auth.socket.gethostbyname", return_value="203.0.113.10"),
            patch(
                "dual_vpn_router.cli.presented_key",
                return_value=("sha256:" + "a" * 64, "vpn-a.example.invalid:203.0.113.10"),
            ),
            patch("dual_vpn_router.cli.subprocess.run", return_value=SimpleNamespace(returncode=0)),
            contextlib.redirect_stdout(output),
        ):
            code = doctor(SimpleNamespace(probe=True, snapshot=None), SAMPLE_CONFIG)
        self.assertEqual(code, 1)
        checks = {item["check"]: item for item in json.loads(output.getvalue())["checks"]}
        self.assertTrue(checks["a:gateway_dns"]["ok"])
        self.assertFalse(checks["a:gateway_route"]["ok"])
        self.assertIn("utun1500", checks["a:gateway_route"]["detail"])

    def test_doctor_detects_route_conflict_and_egress_proxy_state(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            cfg = dict(SAMPLE_CONFIG, proxy_port=port)
            output = io.StringIO()
            with (
                patch(
                    "dual_vpn_router.cli.status",
                    return_value={"state": "stopped", "gateways": {}},
                ),
                patch("dual_vpn_router.cli.platform.system", return_value="Darwin"),
                patch("dual_vpn_router.cli.shutil.which", return_value="/synthetic/openconnect"),
                patch(
                    "dual_vpn_router.cli.existing_routes",
                    return_value={"192.168.10.0/24": {"utun9"}},
                ),
                patch("dual_vpn_router.cli.anyconnect_services", return_value=[]),
                patch("dual_vpn_router.cli.proxy_env_warnings", return_value=[]),
                patch(
                    "dual_vpn_router.cli.subprocess.run",
                    return_value=SimpleNamespace(returncode=0),
                ),
                contextlib.redirect_stdout(output),
            ):
                code = doctor(SimpleNamespace(probe=False, snapshot=None), cfg)
            self.assertEqual(code, 1)
            checks = {item["check"]: item for item in json.loads(output.getvalue())["checks"]}
            self.assertFalse(checks["a:route:192.168.10.0/24"]["ok"])
            self.assertIn("utun9", checks["a:route:192.168.10.0/24"]["detail"])
            self.assertFalse(checks["egress_proxy"]["ok"])
            self.assertIn("already in use", checks["egress_proxy"]["detail"])

            # Running controller that does not advertise proxy_port must fail even if port is open.
            output = io.StringIO()
            with (
                patch(
                    "dual_vpn_router.cli.status",
                    return_value={
                        "state": "running",
                        "gateways": {"a": {"state": "connected", "interface": "utun8"}},
                    },
                ),
                patch("dual_vpn_router.cli.platform.system", return_value="Darwin"),
                patch("dual_vpn_router.cli.shutil.which", return_value="/synthetic/openconnect"),
                patch("dual_vpn_router.cli.existing_routes", return_value={}),
                patch("dual_vpn_router.cli.route_interface", return_value="utun8"),
                patch("dual_vpn_router.cli.anyconnect_services", return_value=[]),
                patch("dual_vpn_router.cli.proxy_env_warnings", return_value=[]),
                patch(
                    "dual_vpn_router.cli.subprocess.run",
                    return_value=SimpleNamespace(returncode=0),
                ),
                contextlib.redirect_stdout(output),
            ):
                code = doctor(SimpleNamespace(probe=False, snapshot=None), cfg)
            self.assertEqual(code, 1)
            checks = {item["check"]: item for item in json.loads(output.getvalue())["checks"]}
            self.assertFalse(checks["egress_proxy"]["ok"])
            self.assertIn("does not advertise proxy", checks["egress_proxy"]["detail"])

    def test_doctor_warns_on_anyconnect_remote_address_mismatch(self):
        output = io.StringIO()
        services = [
            {
                "id": "11111111-2222-3333-4444-555555555555",
                "name": "vpn-b.example.invalid:4443",
                "status": "Disconnected",
                "remote_address": "http://vpn-a.example.invalid:4443",
            }
        ]
        with (
            patch(
                "dual_vpn_router.cli.status",
                return_value={
                    "state": "running",
                    "gateways": {"a": {"state": "connected", "interface": "utun8"}},
                },
            ),
            patch("dual_vpn_router.cli.platform.system", return_value="Darwin"),
            patch("dual_vpn_router.cli.shutil.which", return_value="/synthetic/openconnect"),
            patch("dual_vpn_router.cli.existing_routes", return_value={}),
            patch("dual_vpn_router.cli.route_interface", return_value="utun8"),
            patch("dual_vpn_router.cli.anyconnect_services", return_value=services),
            patch("dual_vpn_router.cli.proxy_env_warnings", return_value=[]),
            patch("dual_vpn_router.cli.subprocess.run", return_value=SimpleNamespace(returncode=0)),
            contextlib.redirect_stdout(output),
        ):
            code = doctor(SimpleNamespace(probe=False, snapshot=None), SAMPLE_CONFIG)
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(len(report["warnings"]), 1)
        self.assertIn("RemoteAddress", report["warnings"][0])
        self.assertEqual(report["anyconnect"], services)

    def test_proxy_env_warnings(self):
        env = {"http_proxy": "http://127.0.0.1:7897", "NO_PROXY": "localhost,127.0.0.1"}
        warnings = proxy_env_warnings(SAMPLE_CONFIG, env)
        self.assertEqual(len(warnings), 1)
        self.assertIn("erp.corp.example", warnings[0])
        covered = {"http_proxy": "http://127.0.0.1:7897", "NO_PROXY": ".corp.example"}
        self.assertEqual(proxy_env_warnings(SAMPLE_CONFIG, covered), [])
        with_proxy_port = dict(SAMPLE_CONFIG, proxy_port=10808)
        self.assertEqual(proxy_env_warnings(with_proxy_port, env), [])


if __name__ == "__main__":
    unittest.main()
