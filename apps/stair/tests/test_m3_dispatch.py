"""Tests for action_mapper, dispatcher, and plan_and_dispatch (M3).

Uses mock HTTP to verify the dispatch channel without a running sysarmor.
"""

from __future__ import annotations

import json
import unittest
from typing import Any

from stair.sidecar.action_mapper import map_action, _CAPABILITY_TO_ACTION


class ActionMapperTests(unittest.TestCase):
    def test_all_33_capabilities_have_mapping(self) -> None:
        from stair.resources.execution_profiles import get_execution_settings
        settings = get_execution_settings()
        for cap in settings["supported_capabilities"]:
            self.assertIn(cap, _CAPABILITY_TO_ACTION, f"unmapped: {cap}")

    def test_kill_process_maps_to_kill(self) -> None:
        result = map_action({"tool_capability": "kill_process", "args": {"process_names": ["/bin/sh"]}, "stage": "Containment"})
        self.assertEqual(result["action"], "kill")
        self.assertEqual(result["capability"], "kill_process")
        self.assertEqual(result["mode"], "enforce")

    def test_delete_file_maps_to_quarantine(self) -> None:
        result = map_action({"tool_capability": "delete_file", "stage": "Eviction"})
        self.assertEqual(result["action"], "quarantine")

    def test_assessment_is_observe_mode(self) -> None:
        result = map_action({"tool_capability": "enumerate_host_profile", "stage": "Assessment"})
        self.assertEqual(result["mode"], "observe")
        self.assertEqual(result["action"], "collect")

    def test_preservation_is_observe_mode(self) -> None:
        result = map_action({"tool_capability": "preserve_artifact_copy", "stage": "Preservation"})
        self.assertEqual(result["mode"], "observe")

    def test_unknown_capability_defaults_to_collect(self) -> None:
        result = map_action({"tool_capability": "nonexistent"})
        self.assertEqual(result["action"], "collect")

    def test_target_serialized_from_entities(self) -> None:
        entities = [{"type": "process", "value": "/bin/sh"}]
        result = map_action({"tool_capability": "kill_process", "target_entities": entities})
        parsed = json.loads(result["target"])
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["value"], "/bin/sh")

    def test_empty_target(self) -> None:
        result = map_action({"tool_capability": "kill_process"})
        self.assertEqual(result["target"], "")


class DispatcherTests(unittest.TestCase):
    def test_dispatch_sends_correct_body(self) -> None:
        from stair.sidecar.dispatcher import ResponseDispatcher
        captured: dict[str, Any] = {}

        class MockResponse:
            def __init__(self, status_code: int, data: dict) -> None:
                self.status_code = status_code
                self._data = data
            def json(self) -> dict:
                return self._data
            def raise_for_status(self) -> None:
                if self.status_code >= 400:
                    raise Exception(f"HTTP {self.status_code}")

        class MockSession:
            def post(self, url: str, **kw: Any) -> MockResponse:
                captured["url"] = url
                captured["body"] = kw["json"]
                return MockResponse(200, {"response_id": "resp-001"})
            def get(self, url: str, **kw: Any) -> MockResponse:
                return MockResponse(200, {"status": "acked", "response_id": "resp-001"})

        import stair.sidecar.dispatcher as disp_mod
        original_post = disp_mod.requests.post
        original_get = disp_mod.requests.get
        session = MockSession()
        disp_mod.requests.post = session.post  # type: ignore
        disp_mod.requests.get = session.get  # type: ignore
        try:
            d = ResponseDispatcher("http://mock:8080", "test-token")
            action = {
                "tool_capability": "kill_process",
                "args": {"process_names": ["/bin/sh"]},
                "target_entities": [{"type": "process", "value": "/bin/sh"}],
                "description": "Kill shell",
                "stage": "Containment",
            }
            rid = d.dispatch_action(action, "agent-a", "tenant-x")
            self.assertEqual(rid, "resp-001")
            self.assertEqual(captured["body"]["action"], "kill")
            self.assertEqual(captured["body"]["capability"], "kill_process")
            self.assertEqual(captured["body"]["mode"], "enforce")
            self.assertEqual(captured["body"]["agent_id"], "agent-a")
            self.assertEqual(captured["body"]["tenant_id"], "tenant-x")
        finally:
            disp_mod.requests.post = original_post  # type: ignore
            disp_mod.requests.get = original_get  # type: ignore


class StairSidecarDispatchTests(unittest.TestCase):
    def test_plan_and_dispatch_returns_response_id(self) -> None:
        from stair.sidecar.service import StairSidecar
        from stair.core.gas_state import GASState

        class MockLLM:
            last_call_meta: dict = {}
            call_history: list = []
            def generate_json(self, role: str, prompt: str, temperature: float = 0.7) -> dict[str, Any]:
                return {"action": {
                    "action_id": "c01", "description": "Kill /bin/sh",
                    "tool_capability": "kill_process",
                    "args": {"process_names": ["/bin/sh"]},
                    "target_entities": [{"type": "process", "value": "/bin/sh"}],
                }}

        class MockDispatcher:
            def dispatch_action(self, action: dict, agent_id: str, tenant_id: str = "default") -> str:
                return "resp-mock-001"

        from stair.sidecar.incident_to_gas import incident_to_gas
        incident = {
            "id": "inc-1", "mitre": ["T1505.003"],
            "labels": {"host_id": "web-01"},
            "contributingSignals": [{
                "id": "s1", "detectorKind": "rule", "stage": 2,
                "labels": {"host_id": "web-01", "peerRole": "attacker", "peerIp": "10.0.0.5"},
                "entities": [{"kind": "process", "key": "process:/bin/sh", "role": "subject"}],
            }],
            "evidence": {"nodes": [], "edges": []},
        }
        sidecar = StairSidecar(llm=MockLLM(), dispatcher=MockDispatcher())
        sidecar.handle_incident(incident)
        action = sidecar.plan_and_dispatch("agent-a")
        self.assertIsNotNone(action)
        assert action is not None
        self.assertEqual(action["response_id"], "resp-mock-001")
        self.assertEqual(action["tool_capability"], "kill_process")

    def test_plan_and_dispatch_without_dispatcher_returns_action(self) -> None:
        from stair.sidecar.service import StairSidecar
        sidecar = StairSidecar()
        action = sidecar.plan_and_dispatch("agent-a")
        self.assertIsNone(action)


if __name__ == "__main__":
    unittest.main()
