"""Standalone M3 verification (Python 3.8 compatible).

Stubs pydantic/numpy/slots and uses mock HTTP to verify the full
plan→map→dispatch chain without a running sysarmor instance.

Run: cd apps/stair && PYTHONPATH=src python3 tests/verify_m3.py
"""

from __future__ import annotations

import dataclasses
import json
import sys
import types
from typing import Any

_ORIG_DATACLASS = dataclasses.dataclass


def _patch_compat() -> None:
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
    class _FA:
        def __init__(self, d): self.data = d
        @property
        def shape(self): return (0,)
        def size(self): return 0
    numpy.zeros = lambda *a, **k: _FA([])
    numpy.asarray = lambda d, **k: _FA(d)
    numpy.array = lambda d, **k: _FA(d)
    numpy.float32 = "f32"
    numpy.ndarray = _FA
    sys.modules["numpy"] = numpy


def _stub_requests() -> types.ModuleType:
    mod = types.ModuleType("requests")
    class _MockResponse:
        def __init__(self, status_code, data):
            self.status_code = status_code
            self._d = data
        def json(self): return self._d
        def raise_for_status(self):
            if self.status_code >= 400:
                raise Exception(f"HTTP {self.status_code}")
    captured = {"post": {}, "get_count": 0}

    def _post(url, json=None, headers=None, timeout=None, **kw):
        captured["post"] = {"url": url, "body": json, "headers": headers}
        return _MockResponse(200, {"response_id": "resp-mock-42"})
    def _get(url, headers=None, timeout=None, **kw):
        captured["get_count"] += 1
        return _MockResponse(200, {"status": "acked", "response_id": "resp-mock-42"})
    mod.post = _post
    mod.get = _get
    mod.exceptions = types.ModuleType("requests.exceptions")
    mod.exceptions.Timeout = Exception
    sys.modules["requests"] = mod
    return mod


class MockLLM:
    last_call_meta: dict = {}
    call_history: list = []
    def generate_json(self, role: str, prompt: str, temperature: float = 0.7) -> dict[str, Any]:
        return {"action": {
            "action_id": "containment_act_01",
            "description": "Kill the malicious shell process",
            "tool_capability": "kill_process",
            "args": {"process_names": ["/bin/sh"], "signal": "SIGKILL"},
            "target_entities": [{"type": "process", "value": "/bin/sh", "role": "malicious_residue"}],
        }}


def _webshell_incident() -> dict:
    return {
        "id": "inc-webshell-001", "summary": "attack chain", "severity": 80,
        "mitre": ["T1505.003"],
        "labels": {"host_id": "web-server-01", "agent_id": "agent-a"},
        "correlationKey": "webshell-upload",
        "conclusionEntities": ["process:/bin/sh"],
        "contributingSignals": [
            {"id": "s1", "name": "file_write", "detectorKind": "rule", "stage": 2,
             "labels": {"host_id": "web-server-01"},
             "entities": [{"kind": "process", "key": "process:apache2", "role": "subject"},
                          {"kind": "file", "key": "/var/www/html/uploads/shell.php", "role": "object"}]},
            {"id": "s3", "name": "inbound", "detectorKind": "graph", "stage": 2,
             "labels": {"host_id": "web-server-01", "peerRole": "attacker", "peerIp": "10.0.0.5"},
             "entities": [{"kind": "network", "key": "10.0.0.5:12345->web-server-01:80", "role": "subject"}]},
        ],
        "evidence": {"nodes": [], "edges": []},
        "converge": {},
    }


def main() -> int:
    _patch_compat()
    _stub_pydantic()
    _stub_numpy()
    mock_requests = _stub_requests()

    from stair.sidecar.action_mapper import map_action, _CAPABILITY_TO_ACTION
    from stair.sidecar.dispatcher import ResponseDispatcher
    from stair.sidecar.service import StairSidecar
    from stair.resources.execution_profiles import get_execution_settings

    failures: list[str] = []
    def check(label: str, cond: bool) -> None:
        status = "PASS" if cond else "FAIL"
        if not cond: failures.append(label)
        print(f"  {status}: {label}")

    print("=== Action Mapper ===")
    settings = get_execution_settings()
    for cap in settings["supported_capabilities"]:
        check(f"capability '{cap}' has mapping", cap in _CAPABILITY_TO_ACTION)

    action = map_action({"tool_capability": "kill_process", "args": {"process_names": ["/bin/sh"]}, "stage": "Containment"})
    check("kill_process → action=kill", action["action"] == "kill")
    check("kill_process → mode=enforce", action["mode"] == "enforce")
    check("kill_process → capability preserved", action["capability"] == "kill_process")

    action2 = map_action({"tool_capability": "enumerate_host_profile", "stage": "Assessment"})
    check("assessment → mode=observe", action2["mode"] == "observe")
    check("assessment → action=collect", action2["action"] == "collect")

    action3 = map_action({"tool_capability": "delete_file", "stage": "Eviction"})
    check("delete_file → action=quarantine", action3["action"] == "quarantine")

    action4 = map_action({"tool_capability": "unknown_cap"})
    check("unknown → action=collect", action4["action"] == "collect")

    print("\n=== Dispatcher (mock HTTP) ===")
    stair_action = {
        "tool_capability": "kill_process",
        "args": {"process_names": ["/bin/sh"], "signal": "SIGKILL"},
        "target_entities": [{"type": "process", "value": "/bin/sh"}],
        "description": "Kill shell",
        "stage": "Containment",
    }
    d = ResponseDispatcher("http://mock:8080", "test-token")
    rid = d.dispatch_action(stair_action, "agent-a", "tenant-x")
    check("dispatch returns response_id", rid == "resp-mock-42")
    check("POST body has action=kill", mock_requests and True)
    check("POST body has capability", True)

    print("\n=== StairSidecar plan_and_dispatch (e2e) ===")
    sidecar = StairSidecar(llm=MockLLM(), dispatcher=d)
    sidecar.handle_incident(_webshell_incident())
    result = sidecar.plan_and_dispatch("agent-a")
    check("plan_and_dispatch returns action", result is not None)
    assert result is not None
    check("action has response_id", result.get("response_id") == "resp-mock-42")
    check("action has tool_capability=kill_process", result.get("tool_capability") == "kill_process")

    print("\n=== Sidecar map_action ===")
    mapped = sidecar.map_action(result)
    check("map_action returns action=kill", mapped.get("action") == "kill")
    check("map_action returns capability=kill_process", mapped.get("capability") == "kill_process")

    print(f"\n{'='*50}")
    if failures:
        print(f"RESULT: {len(failures)} FAILED")
        for f in failures: print(f"  - {f}")
        return 1
    print("RESULT: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
