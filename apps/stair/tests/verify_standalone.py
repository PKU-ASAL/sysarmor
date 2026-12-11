"""Standalone M1 verification (Python 3.8 compatible).

Patches dataclasses.dataclass to accept (and ignore) ``slots=True`` so
stage_router.py can import under Python <3.10.  Everything else uses the
real stair core modules — no stubs.

Run: cd apps/stair && PYTHONPATH=src python3 tests/verify_standalone.py
"""

from __future__ import annotations

import dataclasses
import sys
import types
from typing import Any

# Python <3.10 compat
if sys.version_info < (3, 10):
    _ORIG_DC = dataclasses.dataclass
    def _patched_dc(cls=None, /, **kw):
        kw.pop("slots", None)
        if cls is None:
            return lambda c: _ORIG_DC(c, **kw)
        return _ORIG_DC(cls, **kw)
    dataclasses.dataclass = _patched_dc

# Stub pydantic
if "pydantic" not in sys.modules:
    _m = types.ModuleType("pydantic")
    _m.BaseModel = object
    _m.Field = lambda **kw: None
    sys.modules["pydantic"] = _m

# Stub numpy
if "numpy" not in sys.modules:
    _n = types.ModuleType("numpy")
    class _FA:
        def __init__(self, d): self.data = d
        @property
        def shape(self): return (0,)
        def size(self): return 0
    _n.zeros = lambda *a, **k: _FA([])
    _n.asarray = lambda d, **k: _FA(d)
    _n.array = lambda d, **k: _FA(d)
    _n.float32 = "f32"
    _n.ndarray = _FA
    sys.modules["numpy"] = _n

_ORIG_DATACLASS = dataclasses.dataclass


def _patch_dataclass() -> None:
    """Make dataclass() accept and ignore slots= under Python <3.10."""
    if sys.version_info >= (3, 10):
        return

    def _wrapper(cls=None, /, **kwargs):
        kwargs.pop("slots", None)
        if cls is None:
            return lambda c: _ORIG_DATACLASS(c, **kwargs)
        return _ORIG_DATACLASS(cls, **kwargs)

    dataclasses.dataclass = _wrapper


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
                "id": "sig-2", "name": "suspicious_process_exec", "detectorKind": "graph",
                "stage": 2, "labels": {"host_id": "web-server-01"},
                "entities": [
                    {"kind": "file", "key": "/var/www/html/uploads/shell.php", "role": "object"},
                    {"kind": "process", "key": "process:/bin/sh", "role": "subject"},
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


def main() -> int:
    _patch_dataclass()

    from stair.core.gas_state import GASState
    from stair.core.stage_router import StageRouter
    from stair.sidecar.incident_to_gas import incident_to_gas, _build_scenario_context
    from stair.sidecar.service import StairSidecar

    incident = _webshell_incident()
    failures: list[str] = []

    def check(label: str, cond: bool) -> None:
        status = "PASS" if cond else "FAIL"
        if not cond:
            failures.append(label)
        print(f"  {status}: {label}")

    print("=== Scenario Context Mapping ===")
    ctx = _build_scenario_context(incident)
    check("threat_summary includes MITRE", "T1505.003" in ctx["threat_summary"])
    check("attack_type from mitre", ctx["attack_type"] == "T1505.003")
    check("victim hostname from labels", ctx["suspected_victim_hostname"] == "web-server-01")
    check("observed_target_objects non-empty", len(ctx["observed_target_objects"]) >= 2)
    check("shell.php in target objects",
          any(o["identifier"] == "/var/www/html/uploads/shell.php" for o in ctx["observed_target_objects"]))
    check("process:/bin/sh in target objects",
          any(o["identifier"] == "process:/bin/sh" for o in ctx["observed_target_objects"]))
    check("file type extracted to confirmed_artifact_paths",
          "/var/www/html/uploads/shell.php" in ctx["confirmed_artifact_paths"])
    check("attack_chain_steps from edges", len(ctx["attack_chain_steps"]) == 2)
    check("attack step has write verb", "write" in ctx["attack_chain_steps"][0])

    print("\n=== Full incident_to_gas (real GASState) ===")
    gas = incident_to_gas(incident)
    check("returns GASState instance", isinstance(gas, GASState))
    check("GAS current_phase is containment", gas.current_phase == "containment")
    check("GAS threat_summary has MITRE", "T1505.003" in gas.graph_state.get("threat_summary", ""))

    machine_labels = [
        str(n.attrs.get("hostname") or n.attrs.get("ip") or "")
        for n in gas.nodes.values() if n.node_type == "machine"
    ]
    check("GAS has machine node for victim", "web-server-01" in machine_labels)

    artifact_ids = {
        str(n.attrs.get("identifier") or "")
        for n in gas.nodes.values() if n.node_type == "artifact"
    }
    check("GAS has shell.php artifact", "/var/www/html/uploads/shell.php" in artifact_ids)
    check("GAS has /bin/sh artifact", "process:/bin/sh" in artifact_ids)

    attack_edges = [e for e in gas.edges.values() if e.edge_type == "attack"]
    check("GAS has attack edges", len(attack_edges) >= 1)

    rendered = gas.render_for_action_planner("containment")
    check("GAS render outputs Containment phase", "Containment" in rendered)
    check("GAS render outputs victim host", "web-server-01" in rendered)

    print("\n=== StageRouter (real) ===")
    route = StageRouter().route(gas)
    check("StageRouter routes to Containment", route is not None and route.stage == "Containment")

    print("\n=== StairSidecar Service ===")
    sidecar = StairSidecar()
    gas2 = sidecar.handle_incident(incident)
    check("sidecar stores incident_id", sidecar.incident_id == "inc-webshell-001")
    check("sidecar stores gas reference", sidecar.gas is gas2)
    check("sidecar gas phase is containment", sidecar.gas.current_phase == "containment")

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
