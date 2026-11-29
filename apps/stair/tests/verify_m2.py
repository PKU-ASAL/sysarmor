"""Standalone M2 verification (Python 3.8 compatible).

Stubs out pydantic, numpy, and dataclass(slots=True) so the full planner
chain can be tested without the target Python 3.10+ environment.
Uses a mock LLM that returns a containment action.

Run: cd apps/stair && PYTHONPATH=src python3 tests/verify_m2.py
"""

from __future__ import annotations

import dataclasses
import json
import sys
import types
from typing import Any

_ORIG_DATACLASS = dataclasses.dataclass


def _patch_compat() -> None:
    """Patch Python 3.10+ features for 3.8 compatibility."""
    if sys.version_info >= (3, 10):
        return

    def _wrapper(cls=None, /, **kwargs):
        kwargs.pop("slots", None)
        if cls is None:
            return lambda c: _ORIG_DATACLASS(c, **kwargs)
        return _ORIG_DATACLASS(cls, **kwargs)

    dataclasses.dataclass = _wrapper


def _stub_pydantic() -> None:
    pydantic = types.ModuleType("pydantic")
    pydantic.BaseModel = object
    pydantic.Field = lambda **kw: None
    sys.modules["pydantic"] = pydantic


def _stub_numpy() -> None:
    numpy = types.ModuleType("numpy")

    class _FakeArray:
        def __init__(self, data, dtype=None):
            self.data = data
            self.dtype = dtype
        def __array__(self, *args):
            return self
        @property
        def shape(self):
            return (0,) if not self.data else (len(self.data),)
        def size(self):
            return 0

    def _zeros(shape, dtype=None):
        return _FakeArray([])
    def _asarray(data, dtype=None):
        return _FakeArray(data)
    def _array(data, dtype=None):
        return _FakeArray(data)

    numpy.zeros = _zeros
    numpy.asarray = _asarray
    numpy.array = _array
    numpy.float32 = "float32"
    numpy.ndarray = _FakeArray
    sys.modules["numpy"] = numpy


class MockLLM:
    """Returns a predetermined containment action."""
    last_call_meta: dict[str, Any] = {}
    call_history: list = []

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
            {"id": "sig-1", "name": "suspicious_file_write", "detectorKind": "rule",
             "stage": 2, "labels": {"host_id": "web-server-01"},
             "entities": [
                 {"kind": "process", "key": "process:apache2", "role": "subject"},
                 {"kind": "file", "key": "/var/www/html/uploads/shell.php", "role": "object"},
             ]},
            {"id": "sig-3", "name": "suspicious_inbound_connection", "detectorKind": "graph",
             "stage": 2,
             "labels": {"host_id": "web-server-01", "peerRole": "attacker",
                        "peerIp": "10.0.0.5", "peerHostId": "kali-01"},
             "entities": [
                 {"kind": "network", "key": "10.0.0.5:12345->web-server-01:80", "role": "subject"},
             ]},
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


def main() -> int:
    _patch_compat()
    _stub_pydantic()
    _stub_numpy()

    from stair.sidecar.incident_to_gas import incident_to_gas
    from stair.sidecar.planner_service import plan_one_step
    from stair.sidecar.service import StairSidecar
    from stair.resources.execution_profiles import get_execution_settings, get_phase_allowed_capabilities

    incident = _webshell_incident()
    gas = incident_to_gas(incident)
    llm = MockLLM()
    failures: list[str] = []

    def check(label: str, cond: bool) -> None:
        status = "PASS" if cond else "FAIL"
        if not cond:
            failures.append(label)
        print(f"  {status}: {label}")

    print("=== Planner Service ===")
    action = plan_one_step(gas, llm)
    check("plan_one_step returns non-None", action is not None)
    assert action is not None
    check("action has tool_capability", "tool_capability" in action)
    check("action has args", "args" in action)
    check("action has target_entities", "target_entities" in action)
    check("action tool_capability is kill_process", action.get("tool_capability") == "kill_process")
    check("action has stage=Containment", action.get("stage") == "Containment")
    check("action has recovery_focus", bool(action.get("recovery_focus")))

    print("\n=== Capability Allowlist ===")
    settings = get_execution_settings()
    check("execution_settings has 33 capabilities", len(settings["supported_capabilities"]) == 33)
    allowed = get_phase_allowed_capabilities("containment", settings["supported_capabilities"])
    check("containment allows kill_process", "kill_process" in allowed)
    check("containment allows isolate_host_network", "isolate_host_network" in allowed)
    check("containment does NOT allow delete_file", "delete_file" not in allowed)

    print("\n=== StairSidecar end-to-end ===")
    sidecar = StairSidecar(llm=llm)
    sidecar.handle_incident(incident)
    action2 = sidecar.plan_one_step()
    check("sidecar plan_one_step returns action", action2 is not None)
    check("sidecar action capability is kill_process",
          action2 is not None and action2.get("tool_capability") == "kill_process")

    print("\n=== Edge Cases ===")
    check("plan_one_step(None, llm) returns None", plan_one_step(None, llm) is None)
    sidecar_no_llm = StairSidecar()
    sidecar_no_llm.handle_incident(incident)
    check("plan without LLM returns None", sidecar_no_llm.plan_one_step() is None)

    print(f"\n{'='*50}")
    if failures:
        print(f"RESULT: {len(failures)} FAILED")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("RESULT: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
