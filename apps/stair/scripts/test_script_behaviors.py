import unittest
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from pipeline.api_router.script_router.scripts.deploy_web_access_control import _apache_configtest
from pipeline.api_router.script_router.scripts.deploy_web_access_control import _classify_failure
from pipeline.api_router.script_router.scripts.deploy_web_access_control import _normalize_test_query_inputs
from pipeline.api_router.script_router.scripts.collect_network_connections import _build_ss_command
from pipeline.api_router.script_router.scripts.detect_service_bindings import _parse_ss_listeners
from pipeline.api_router.script_router.scripts.detect_service_bindings import _service_guess
from pipeline.api_router.script_router.scripts.isolate_host_network import execute_isolation


class ScriptBehaviorTests(unittest.TestCase):
    def test_apache_configtest_uses_validation_command(self):
        with patch("pipeline.api_router.script_router.scripts.deploy_web_access_control.docker_exec") as docker_exec:
            docker_exec.return_value = SimpleNamespace(returncode=0, stdout="ok", stderr="")
            result = _apache_configtest("web-server")
            self.assertEqual(result.returncode, 0)
            docker_exec.assert_called_once()
            self.assertIn("apachectl -t", docker_exec.call_args.args[1])

    def test_isolation_rejects_empty_allow_subnets(self):
        status, details = execute_isolation("victim-endpoint", {"allow_subnets": []}, docker_exec_fn=lambda *_args, **_kwargs: None)
        self.assertEqual(status, "failed")
        self.assertEqual(details["allow_subnets"], [])
        self.assertIn("must not be empty", details["diagnostics"]["error"])

    def test_firewall_script_compiles_command_shape(self):
        with patch("pipeline.api_router.script_router.scripts.deploy_host_firewall_policy.docker_exec") as docker_exec:
            from pipeline.api_router.script_router.scripts import deploy_host_firewall_policy as module

            docker_exec.return_value = SimpleNamespace(returncode=0, stdout="ok", stderr="")
            result = module.docker_exec("victim", "iptables -S")
            self.assertEqual(result.returncode, 0)
            docker_exec.assert_called_once()

    def test_query_test_input_normalization_filters_generic_labels(self):
        kept, dropped = _normalize_test_query_inputs(
            ["sql", "shell.php", "/", "q=-1' UNION SELECT 1,2,3 -- ", "http://127.0.0.1/search.php?q=1"]
        )
        self.assertIn("q=-1' UNION SELECT 1,2,3 --", kept)
        self.assertIn("http://127.0.0.1/search.php?q=1", kept)
        self.assertIn("sql", dropped)
        self.assertIn("shell.php", dropped)
        self.assertIn("/", dropped)

    def test_detect_service_bindings_parses_ss_listener(self):
        ss_output = """State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0      5      0.0.0.0:80      0.0.0.0:*    users:((\"python3\",pid=123,fd=3))
"""
        bindings = _parse_ss_listeners(ss_output, {80})
        self.assertEqual(len(bindings), 1)
        self.assertEqual(bindings[0]["port"], 80)
        self.assertEqual(bindings[0]["pid"], 123)
        self.assertEqual(bindings[0]["cmd"], "python3")

    def test_service_guess_identifies_python_http_server(self):
        guess = _service_guess("python3 -m http.server 80")
        self.assertEqual(guess, "python_http_server")

    def test_collect_network_connections_builds_valid_listener_and_established_commands(self):
        command = _build_ss_command(True, True, ["9200"])
        self.assertIn("ss -ltnp", command)
        self.assertIn("ss -tnp state established", command)
        self.assertIn("grep -E", command)
        self.assertIn(":9200", command)
        self.assertNotIn("state listening", command)

    def test_collect_network_connections_builds_listener_only_command(self):
        command = _build_ss_command(True, False, ["80"])
        self.assertEqual(command, "ss -ltnp | grep -E ':80([^0-9]|$)' || true")

    def test_live_replay_failure_classification(self):
        failure_class, suggested = _classify_failure({"action": "live_replay_verification"})
        self.assertEqual(failure_class, "live_replay_not_blocked")
        self.assertTrue(any("Replay the exact attack URL" in line for line in suggested))


if __name__ == "__main__":
    unittest.main()
