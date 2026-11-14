"""Tests for the Stage-Specialized Agent Planner (M2).

Requires Python 3.10+ with pydantic, numpy, requests installed.
Uses a mock LLM backend that returns a predetermined containment action.
"""

from __future__ import annotations

import unittest
from typing import Any

from stair.core.gas_state import GASState
from stair.core.llm_backend import BaseLLMBackend
from stair.core.stage_router import StageRouter
from stair.resources.execution_profiles import get_execution_settings, get_phase_allowed_capabilities
from stair.sidecar.incident_to_gas import incident_to_gas
from stair.sidecar.planner_service import plan_one_step
from stair.sidecar.service import StairSidecar


class MockLLM(BaseLLMBackend):
    """Returns a predetermined containment action for testing."""

    def generate_json(self, role: str, prompt: str, temperature: float = 0.7) -> dict[str, Any]:
        return {
            "action": {
                "action_id": "containment_act_01",
                "description": "Kill the malicious shell process spawned by the webshell",
                "tool_capability": "kill_process",
                "args": {"process_names": ["/bin/sh"], "signal": "SIGKILL"},
                "target_entities": [
                    {"type": "process", "value": "/bin/sh", "role": "malicious_residue"},
                ],
            }
        }


def _webshell_incident() -> dict:
    return {
        "id": "inc-webshell-001",
        "summary": "SysArmor detected a causal attack chain",
        "severity": 80,
        "mitre": ["T1505.003"],
        "labels": {"host_id": "web-server-01", "agent_id": "agent-a"},
        "correlationKey": "webshell-upload",
        "conclusionEntities": ["process:/bin/sh"],
        "contributingSignals": [
            {
                "id": "sig-1", "name": "suspicious_file_write", "detectorKind": "rule",
                "stage": 2, "labels": {"host_id": "web-server-01"},
                "entities": [
                    {"kind": "process", "key": "process:apache2", "role": "subject"},
                    {"kind": "file", "key": "/var/www/html/uploads/shell.php", "role": "object"},
                ],
            },
            {
                "id": "sig-3", "name": "suspicious_inbound_connection", "detectorKind": "graph",
                "stage": 2,
                "labels": {
                    "host_id": "web-server-01", "peerRole": "attacker",
                    "peerIp": "10.0.0.5", "peerHostId": "kali-01",
                },
                "entities": [
                    {"kind": "network", "key": "10.0.0.5:12345->web-server-01:80", "role": "subject"},
                ],
            },
        ],
        "evidence": {
            "nodes": [
                {"id": "process:apache2", "kind": "process", "label": "process:apache2",
                 "entities": [{"kind": "process", "key": "process:apache2", "role": "subject"}]},
                {"id": "file:shell", "kind": "file", "label": "file:shell",
                 "entities": [{"kind": "file", "key": "/var/www/html/uploads/shell.php", "role": "object"}]},
                {"id": "process:sh", "kind": "process", "label": "process:sh",
                 "entities": [{"kind": "process", "key": "process:/bin/sh", "role": "subject"}]},
            ],
            "edges": [
                {"id": "e1", "from": "process:apache2", "to": "file:shell", "kind": "write", "eventRefs": [], "incomplete": False},
                {"id": "e2", "from": "file:shell", "to": "process:sh", "kind": "execve", "eventRefs": [], "incomplete": False},
            ],
        },
        "converge": {"method": "shortest_path", "score": 2.0, "controls": []},
    }


class PlannerServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.gas = incident_to_gas(_webshell_incident())
        self.llm = MockLLM()

    def test_plan_one_step_returns_action(self) -> None:
        action = plan_one_step(self.gas, self.llm)
        self.assertIsNotNone(action)
        assert action is not None
        self.assertIn("tool_capability", action)
        self.assertIn("args", action)
        self.assertIn("target_entities", action)

    def test_action_capability_in_containment_allowlist(self) -> None:
        action = plan_one_step(self.gas, self.llm)
        assert action is not None
        settings = get_execution_settings()
        allowed = get_phase_allowed_capabilities("containment", settings["supported_capabilities"])
        self.assertIn(action["tool_capability"], allowed)

    def test_action_has_stage_and_focus(self) -> None:
        action = plan_one_step(self.gas, self.llm)
        assert action is not None
        self.assertEqual(action["stage"], "Containment")
        self.assertTrue(action["recovery_focus"])

    def test_returns_none_when_no_gas(self) -> None:
        action = plan_one_step(None, self.llm)
        self.assertIsNone(action)


class StairSidecarPlanTests(unittest.TestCase):
    def test_handle_incident_then_plan(self) -> None:
        sidecar = StairSidecar(llm=MockLLM())
        sidecar.handle_incident(_webshell_incident())
        action = sidecar.plan_one_step()
        self.assertIsNotNone(action)
        assert action is not None
        self.assertEqual(action["tool_capability"], "kill_process")

    def test_plan_without_llm_returns_none(self) -> None:
        sidecar = StairSidecar()
        sidecar.handle_incident(_webshell_incident())
        self.assertIsNone(sidecar.plan_one_step())


if __name__ == "__main__":
    unittest.main()
