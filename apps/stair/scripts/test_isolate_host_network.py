import sys
import unittest
from pathlib import Path
from subprocess import CompletedProcess


SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import isolate_host_network  # noqa: E402


class IsolateHostNetworkScriptTests(unittest.TestCase):
    def test_empty_allow_subnets_fails_validation(self):
        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": []},
            docker_exec_fn=lambda *_args, **_kwargs: CompletedProcess([], 0, "", ""),
        )

        self.assertEqual(status, "failed")
        self.assertIn("must not be empty", details["diagnostics"]["error"])

    def test_placeholder_allow_subnet_fails_validation(self):
        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["IR-MGMT-SUBNET-PLACEHOLDER"]},
            docker_exec_fn=lambda *_args, **_kwargs: CompletedProcess([], 0, "", ""),
        )

        self.assertEqual(status, "failed")
        self.assertIn("placeholder", details["diagnostics"]["error"])

    def test_invalid_cidr_fails_validation(self):
        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["not-a-cidr"]},
            docker_exec_fn=lambda *_args, **_kwargs: CompletedProcess([], 0, "", ""),
        )

        self.assertEqual(status, "failed")
        self.assertIn("CIDR", details["diagnostics"]["error"])

    def test_missing_firewall_tools_returns_failed(self):
        def _fake_exec(*_args, **_kwargs):
            return CompletedProcess([], 1, "", "not found")

        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["10.10.0.0/24"]},
            docker_exec_fn=_fake_exec,
        )

        self.assertEqual(status, "failed")
        self.assertIn("No supported firewall backend", details["diagnostics"]["error"])

    def test_iptables_backend_success(self):
        executed_commands: list[str] = []

        def _fake_exec(_container: str, command: str, timeout: int = 120):
            del timeout
            executed_commands.append(command)
            if "command -v iptables" in command:
                return CompletedProcess([], 0, "", "")
            if "LLM4PB_ISOLATE_OUT" in command and " -S " in command:
                return CompletedProcess([], 0, "chain-rules", "")
            return CompletedProcess([], 0, "", "")

        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["10.10.0.0/24", "10.10.0.0/24"]},
            docker_exec_fn=_fake_exec,
        )

        self.assertEqual(status, "success")
        self.assertEqual(details["applied_backend"], "iptables")
        self.assertEqual(details["allow_subnets"], ["10.10.0.0/24"])
        self.assertIn("chain-rules", details["verification_output"])
        self.assertTrue(any("-A \"$CHAIN\" -d 10.10.0.0/24 -j ACCEPT" in cmd for cmd in executed_commands))

    def test_verification_failure_returns_failed(self):
        def _fake_exec(_container: str, command: str, timeout: int = 120):
            del timeout
            if "command -v iptables" in command:
                return CompletedProcess([], 0, "", "")
            if "LLM4PB_ISOLATE_OUT" in command and " -S " in command:
                return CompletedProcess([], 4, "", "verification failed")
            return CompletedProcess([], 0, "", "")

        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["172.20.0.0/16"]},
            docker_exec_fn=_fake_exec,
        )

        self.assertEqual(status, "failed")
        self.assertEqual(details["applied_backend"], "iptables")
        self.assertIn("verification failed", details["diagnostics"]["apply_details"]["stderr"])

    def test_block_ips_overlap_allow_subnets_succeeds_with_drop_rules(self):
        """When block_ips overlap allow_subnets, explicit DROP rules are inserted instead of rejecting."""
        executed_commands: list[str] = []

        def _fake_exec(_container: str, command: str, timeout: int = 120):
            del timeout
            executed_commands.append(command)
            if "command -v iptables" in command:
                return CompletedProcess([], 0, "", "")
            return CompletedProcess([], 0, "chain-rules", "")

        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["172.20.0.0/16"], "block_ips": ["172.20.20.4"]},
            docker_exec_fn=_fake_exec,
        )

        self.assertEqual(status, "success")
        self.assertEqual(details["applied_backend"], "iptables")
        self.assertIn("attacker_overlap_note", details["diagnostics"])
        self.assertTrue(details["diagnostics"]["attacker_validation"]["warnings"])
        self.assertIn("explicit DROP rules will be inserted", details["diagnostics"]["attacker_validation"]["warnings"][0])
        rule_cmd = [cmd for cmd in executed_commands if "LLM4PB_ISOLATE" in cmd]
        self.assertTrue(len(rule_cmd) > 0)
        iptables_cmd = rule_cmd[0]
        drop_pos = iptables_cmd.find("-d 172.20.20.4 -j DROP")
        accept_pos = iptables_cmd.find("-d 172.20.0.0/16 -j ACCEPT")
        self.assertNotEqual(drop_pos, -1, "DROP rule for block_ip not found")
        self.assertNotEqual(accept_pos, -1, "ACCEPT rule for allow_subnet not found")
        self.assertLess(drop_pos, accept_pos, "DROP rule must come before ACCEPT rule")

    def test_broad_allowlist_without_block_ips_adds_scope_warning(self):
        def _fake_exec(_container: str, command: str, timeout: int = 120):
            del timeout
            if "command -v iptables" in command:
                return CompletedProcess([], 0, "", "")
            return CompletedProcess([], 0, "chain-rules", "")

        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["172.20.0.0/16"]},
            docker_exec_fn=_fake_exec,
        )

        self.assertEqual(status, "success")
        self.assertIn("allowlist_scope_warnings", details["diagnostics"])
        self.assertIn("no explicit attacker block_ips", details["diagnostics"]["allowlist_scope_warnings"][0])

    def test_ipv6_allowlists_use_ip6tables_commands(self):
        executed_commands: list[str] = []

        def _fake_exec(_container: str, command: str, timeout: int = 120):
            del timeout
            executed_commands.append(command)
            if "command -v iptables" in command:
                return CompletedProcess([], 0, "", "")
            return CompletedProcess([], 0, "chain-rules", "")

        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {
                "allow_subnets": ["172.20.20.2/32", "3fff:172:20:20::2/128"],
                "block_ips": ["172.20.20.4", "3fff:172:20:20::4"],
            },
            docker_exec_fn=_fake_exec,
        )

        self.assertEqual(status, "success")
        self.assertEqual(details["applied_backend"], "iptables")
        cmd = next(cmd for cmd in executed_commands if "LLM4PB_ISOLATE_OUT" in cmd)
        self.assertIn('iptables -A "$CHAIN" -d 172.20.20.4 -j DROP', cmd)
        self.assertIn('iptables -A "$CHAIN" -d 172.20.20.2/32 -j ACCEPT', cmd)
        self.assertIn('ip6tables -A "$CHAIN6" -d 3fff:172:20:20::4 -j DROP', cmd)
        self.assertIn('ip6tables -A "$CHAIN6" -d 3fff:172:20:20::2/128 -j ACCEPT', cmd)


if __name__ == "__main__":
    unittest.main()