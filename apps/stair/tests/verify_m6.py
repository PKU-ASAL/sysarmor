"""Tests for M6: GAS updater, experience bridge, and response loop.

Stubs pydantic/numpy/slots for Python 3.8 compatibility.
"""

from __future__ import annotations

import dataclasses
import json
import os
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


def _stub_requests() -> None:
    mod = types.ModuleType("requests")
    class _Resp:
        def __init__(self, sc, d):
            self.status_code = sc; self._d = d
        def json(self): return self._d
        def raise_for_status(self): pass
    mod.post = lambda *a, **k: _Resp(200, {"response_id": "r1"})
    mod.get = lambda *a, **k: _Resp(200, {"status": "acked", "message": "effect=effective", "executed": True, "accepted": True})
    mod.exceptions = types.ModuleType("requests.exceptions")
    mod.exceptions.Timeout = Exception
    sys.modules["requests"] = mod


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


def _webshell_incident() -> dict:
    return {
        "id": "inc-ws-001", "summary": "attack chain", "severity": 80,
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
    _stub_requests()

    from stair.sidecar.incident_to_gas import incident_to_gas
    from stair.sidecar.gas_updater import update_gas
    from stair.sidecar.experience_bridge import ExperienceBridge
    from stair.sidecar.dispatcher import ResponseDispatcher, _enrich_with_effect
    from stair.sidecar.service import StairSidecar

    failures: list[str] = []
    def check(label: str, cond: bool) -> None:
        status = "PASS" if cond else "FAIL"
        if not cond: failures.append(label)
        print(f"  {status}: {label}")

    print("=== Effect Label Parsing ===")
    enriched = _enrich_with_effect({"message": "script kill_process succeeded: effect=effective"})
    check("effect=effective parsed", enriched.get("effect_label") == "effective")
    enriched2 = _enrich_with_effect({"message": "no effect label"})
    check("no effect → empty", enriched2.get("effect_label") == "")

    print("\n=== GAS Updater ===")
    gas = incident_to_gas(_webshell_incident())
    initial_step = gas.step_index
    action = {"tool_capability": "kill_process", "stage": "Containment", "args": {"process_names": ["/bin/sh"]}, "description": "Kill shell"}
    ack = {"accepted": True, "executed": True, "message": "effect=effective", "effect_label": "effective"}
    updated_gas = update_gas(gas, action, ack, "effective")
    check("GAS step_index incremented", updated_gas.step_index == initial_step + 1)
    response_edges = [e for e in updated_gas.edges.values() if e.edge_type == "response"]
    check("GAS has response edge after update", len(response_edges) >= 1)

    print("\n=== Experience Bridge ===")
    import tempfile
    tmpdir = tempfile.mkdtemp()
    bridge = ExperienceBridge(os.path.join(tmpdir, "exp.jsonl"))
    exp_id = bridge.record(updated_gas, action, ack, "effective", "inc-ws-001")
    check("experience record returns id", exp_id.startswith("exp-"))
    check("experience file exists", os.path.exists(os.path.join(tmpdir, "exp.jsonl")))
    with open(os.path.join(tmpdir, "exp.jsonl")) as f:
        record = json.loads(f.readline())
    check("record has effect_label=effective", record.get("effect_label") == "effective")
    check("record has tool_capability=kill_process", record.get("tool_capability") == "kill_process")
    check("record has phase=containment", record.get("phase") == "containment")

    print("\n=== Response Loop (e2e) ===")
    dispatcher = ResponseDispatcher("http://mock:8080", "token")
    sidecar = StairSidecar(llm=MockLLM(), dispatcher=dispatcher, experience_bridge=bridge)
    sidecar.handle_incident(_webshell_incident())
    results = sidecar.run_response_loop("agent-a", max_steps=3)
    check("loop returns results", len(results) >= 1)
    if results:
        first = results[0]
        check("first step has action", "action" in first)
        check("first step has ack", "ack" in first)
        check("first step has effect_label", "effect_label" in first)
        check("first step effect=effective", first.get("effect_label") == "effective")
        check("first step has experience_id", "experience_id" in first)

    print("\n=== Loop Without Dispatcher (dry run) ===")
    sidecar2 = StairSidecar(llm=MockLLM(), experience_bridge=bridge)
    sidecar2.handle_incident(_webshell_incident())
    results2 = sidecar2.run_response_loop("agent-a", max_steps=2)
    check("dry run loop returns results", len(results2) >= 1)
    if results2:
        check("dry run ack accepted", results2[0].get("ack", {}).get("accepted") is True)

    print(f"\n{'='*50}")
    if failures:
        print(f"RESULT: {len(failures)} FAILED")
        for f in failures: print(f"  - {f}")
        return 1
    print("RESULT: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
