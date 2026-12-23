"""Tests for the Incident -> GASState adapter.

Uses a realistic webshell-attack Incident fixture that mirrors the proto
shapes produced by sysarmor streaming (GraphNode/GraphEdge/EntityRef/Signal).
"""

from __future__ import annotations

import unittest

from stair.core.gas_state import GASState
from stair.core.stage_router import StageRouter
from stair.sidecar.incident_to_gas import incident_to_gas
from stair.sidecar.service import StairSidecar


def _webshell_incident() -> dict:
    """A realistic Incident protojson dict for a webshell upload attack."""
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
                "id": "sig-1",
                "name": "suspicious_file_write",
                "detectorKind": "rule",
                "stage": 2,
                "labels": {"host_id": "web-server-01", "agent_id": "agent-a"},
                "entities": [
                    {"kind": "process", "key": "process:apache2", "role": "subject"},
                    {"kind": "file", "key": "/var/www/html/uploads/shell.php", "role": "object"},
                ],
            },
            {
                "id": "sig-2",
                "name": "suspicious_process_exec",
                "detectorKind": "graph",
                "stage": 2,
                "labels": {"host_id": "web-server-01", "agent_id": "agent-a"},
                "entities": [
                    {"kind": "file", "key": "/var/www/html/uploads/shell.php", "role": "object"},
                    {"kind": "process", "key": "process:/bin/sh", "role": "subject"},
                ],
            },
            {
                "id": "sig-3",
                "name": "suspicious_inbound_connection",
                "detectorKind": "graph",
                "stage": 2,
                "labels": {
                    "host_id": "web-server-01",
                    "agent_id": "agent-a",
                    "peerRole": "attacker",
                    "peerIp": "10.0.0.5",
                    "peerHostId": "kali-01",
                },
                "entities": [
                    {"kind": "network", "key": "10.0.0.5:12345->web-server-01:80", "role": "subject"},
                ],
            },
        ],
        "evidence": {
            "nodes": [
                {
                    "id": "process:apache2",
                    "kind": "process",
                    "label": "process:apache2",
                    "entities": [{"kind": "process", "key": "process:apache2", "role": "subject"}],
                },
                {
                    "id": "file:/var/www/html/uploads/shell.php",
                    "kind": "file",
                    "label": "file:/var/www/html/uploads/shell.php",
                    "entities": [{"kind": "file", "key": "/var/www/html/uploads/shell.php", "role": "object"}],
                },
                {
                    "id": "process:/bin/sh",
                    "kind": "process",
                    "label": "process:/bin/sh",
                    "entities": [{"kind": "process", "key": "process:/bin/sh", "role": "subject"}],
                },
            ],
            "edges": [
                {
                    "id": "edge-1",
                    "from": "process:apache2",
                    "to": "file:/var/www/html/uploads/shell.php",
                    "kind": "write",
                    "eventRefs": [],
                    "incomplete": False,
                },
                {
                    "id": "edge-2",
                    "from": "file:/var/www/html/uploads/shell.php",
                    "to": "process:/bin/sh",
                    "kind": "execve",
                    "eventRefs": [],
                    "incomplete": False,
                },
            ],
        },
        "converge": {"method": "shortest_path", "score": 2.0, "controls": []},
    }


class IncidentToGasTests(unittest.TestCase):
    def setUp(self) -> None:
        self.incident = _webshell_incident()
        self.gas = incident_to_gas(self.incident)

    def test_returns_gas_state(self) -> None:
        self.assertIsInstance(self.gas, GASState)

    def test_current_phase_is_containment(self) -> None:
        self.assertEqual(self.gas.current_phase, "containment")

    def test_has_machine_node_for_victim(self) -> None:
        machines = [n for n in self.gas.nodes.values() if n.node_type == "machine"]
        labels = [_machine_label(n.attrs) for n in machines]
        self.assertIn("web-server-01", labels)

    def test_has_artifact_nodes_from_evidence(self) -> None:
        artifacts = [n for n in self.gas.nodes.values() if n.node_type == "artifact"]
        identifiers = {str(n.attrs.get("identifier") or "") for n in artifacts}
        self.assertIn("/var/www/html/uploads/shell.php", identifiers)
        self.assertIn("process:/bin/sh", identifiers)

    def test_has_attack_edges(self) -> None:
        attack_edges = [e for e in self.gas.edges.values() if e.edge_type == "attack"]
        self.assertGreaterEqual(len(attack_edges), 1)

    def test_render_for_planner_outputs_machines(self) -> None:
        rendered = self.gas.render_for_action_planner("containment")
        self.assertIn("Containment", rendered)
        self.assertIn("web-server-01", rendered)

    def test_threat_summary_includes_mitre(self) -> None:
        threat = self.gas.graph_state.get("threat_summary", "")
        self.assertIn("T1505.003", threat)

    def test_stage_router_routes_to_containment(self) -> None:
        route = StageRouter().route(self.gas)
        self.assertIsNotNone(route)
        assert route is not None
        self.assertEqual(route.stage, "Containment")


class StairSidecarTests(unittest.TestCase):
    def test_handle_incident_stores_gas(self) -> None:
        sidecar = StairSidecar()
        gas = sidecar.handle_incident(_webshell_incident())
        self.assertEqual(sidecar.incident_id, "inc-webshell-001")
        self.assertIs(sidecar.gas, gas)
        self.assertEqual(sidecar.gas.current_phase, "containment")


def _machine_label(attrs: dict) -> str:
    return str(attrs.get("hostname") or attrs.get("ip") or "")


if __name__ == "__main__":
    unittest.main()
