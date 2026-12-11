import sys
import unittest
from pathlib import Path
from subprocess import CompletedProcess


SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import isolate_host_network  # noqa: E402


def _fake_host_exec_factory(container_ip="10.204.0.20", gateway="10.204.0.1",
                            short_id="ab12cd34", commands=None, fail_on=None):
    def _fake_exec(command: str, timeout: int = 120):
        del timeout
        if commands is not None:
            commands.append(command)
        if fail_on and fail_on in command:
            return CompletedProcess([], 1, "", fail_on)
        if "docker inspect" in command and ".IPAddress" in command:
            return CompletedProcess([], 0, container_ip, "")
        if "docker inspect" in command and ".Gateway" in command:
            return CompletedProcess([], 0, gateway, "")
        if "docker inspect" in command and ".Id" in command:
            return CompletedProcess([], 0, short_id * 4, "")
        if "iptables -S" in command:
            return CompletedProcess([], 0, "chain-rules", "")
        return CompletedProcess([], 0, "", "")
    return _fake_exec


class IsolateHostNetworkScriptTests(unittest.TestCase):
    def test_empty_allow_subnets_fails_validation(self):
        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": []},
            exec_fn=_fake_host_exec_factory(),
        )

        self.assertEqual(status, "failed")
        self.assertIn("must not be empty", details["diagnostics"]["error"])

    def test_placeholder_allow_subnet_fails_validation(self):
        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["IR-MGMT-SUBNET-PLACEHOLDER"]},
            exec_fn=_fake_host_exec_factory(),
        )

        self.assertEqual(status, "failed")
        self.assertIn("placeholder", details["diagnostics"]["error"])

    def test_invalid_cidr_fails_validation(self):
        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["not-a-cidr"]},
            exec_fn=_fake_host_exec_factory(),
        )

        self.assertEqual(status, "failed")
        self.assertIn("CIDR", details["diagnostics"]["error"])

    def test_container_ip_resolution_failure_returns_failed(self):
        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["10.10.0.0/24"]},
            exec_fn=_fake_host_exec_factory(container_ip=""),
        )

        self.assertEqual(status, "failed")
        self.assertIn("cannot resolve IP", details["diagnostics"]["apply_details"]["stderr"])

    def test_host_iptables_success(self):
        commands: list[str] = []

        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["10.10.0.0/24", "10.10.0.0/24"]},
            exec_fn=_fake_host_exec_factory(commands=commands),
        )

        self.assertEqual(status, "success")
        self.assertEqual(details["applied_backend"], "host-iptables")
        self.assertEqual(details["allow_subnets"], ["10.10.0.0/24"])
        self.assertIn("chain-rules", details["verification_output"])
        self.assertTrue(any("-A LLM4PB-HOST-ISO-ab12cd34 -d 10.10.0.0/24 -j ACCEPT" in cmd for cmd in commands))
        self.assertTrue(any("-I DOCKER-USER 1 -s 10.204.0.20 -j LLM4PB-HOST-ISO-ab12cd34" in cmd for cmd in commands))
        self.assertTrue(any("-I DOCKER-USER 1 -d 10.204.0.20 -j LLM4PB-HOST-ISOIN-ab12cd34" in cmd for cmd in commands))
        self.assertTrue(any("-A LLM4PB-HOST-ISO-ab12cd34 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" in cmd for cmd in commands))

    def test_block_ips_inserted_before_allow_subnets(self):
        commands: list[str] = []

        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["172.20.0.0/16"], "block_ips": ["172.20.20.4"]},
            exec_fn=_fake_host_exec_factory(commands=commands),
        )

        self.assertEqual(status, "success")
        self.assertEqual(details["applied_backend"], "host-iptables")
        self.assertIn("attacker_overlap_note", details["diagnostics"])
        joined = "\n".join(commands)
        self.assertLess(
            joined.index("-d 172.20.20.4 -j DROP"),
            joined.index("-d 172.20.0.0/16 -j ACCEPT"),
        )

    def test_verification_failure_returns_failed(self):
        status, details = isolate_host_network.execute_isolation(
            "victim-endpoint",
            {"allow_subnets": ["172.20.0.0/16"]},
            exec_fn=_fake_host_exec_factory(fail_on="iptables -S"),
        )

        self.assertEqual(status, "failed")
        self.assertEqual(details["applied_backend"], "host-iptables")
        self.assertIn("iptables -S", details["diagnostics"]["apply_details"]["stderr"])


if __name__ == "__main__":
    unittest.main()
