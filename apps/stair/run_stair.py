#!/usr/bin/env python3
"""STAIR sidecar 启动脚本 — 填入了所有参数的完整可运行版本。

两种模式：
  1. --mock   : mock LLM + mock dispatcher，不需要 sysarmor / LLM 服务，验证闭环逻辑
  2. --live   : 真实 LLM + 真实 dispatcher，需要 sysarmor manager 在运行

用法:
  cd apps/stair
  PYTHONPATH=src python3 run_stair.py --mock
  PYTHONPATH=src python3 run_stair.py --live \
    --llm-key sk-xxx \
    --llm-url https://api.deepseek.com \
    --llm-model deepseek-chat \
    --manager-url https://10.66.0.10:9443 \
    --manager-token eyJ... \
    --agent-id agent-a \
    --tenant-id default
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
import tempfile
from typing import Any

# Python <3.10 compat: dataclass(slots=True) not supported
if sys.version_info < (3, 10):
    _orig = dataclasses.dataclass
    def _patched(cls=None, /, **kw):
        kw.pop("slots", None)
        if cls is None:
            return lambda c: _orig(c, **kw)
        return _orig(cls, **kw)
    dataclasses.dataclass = _patched

# Stub pydantic (not installed in dev env)
if "pydantic" not in sys.modules:
    import types
    _mod = types.ModuleType("pydantic")
    _mod.BaseModel = object
    _mod.Field = lambda **kw: None
    sys.modules["pydantic"] = _mod

# Stub numpy (not installed in dev env)
if "numpy" not in sys.modules:
    import types
    _np = types.ModuleType("numpy")
    class _FA:
        def __init__(self, d): self.data = d
        @property
        def shape(self): return (0,)
        def size(self): return 0
    _np.zeros = lambda *a, **k: _FA([])
    _np.asarray = lambda d, **k: _FA(d)
    _np.array = lambda d, **k: _FA(d)
    _np.float32 = "f32"
    _np.ndarray = _FA
    sys.modules["numpy"] = _np


def _webshell_incident() -> dict:
    """构造一个 webshell 攻击的 Incident protojson（用于测试）。"""
    return {
        "id": "inc-webshell-test-001",
        "summary": "SysArmor detected a causal attack chain",
        "severity": 80,
        "mitre": ["T1505.003"],
        "labels": {"host_id": "node-a", "agent_id": "agent-a"},
        "correlationKey": "webshell-upload",
        "conclusionEntities": ["process:/bin/sh"],
        "contributingSignals": [
            {
                "id": "sig-1",
                "name": "suspicious_file_write",
                "detectorKind": "rule",
                "stage": 2,
                "labels": {"host_id": "node-a"},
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
                "labels": {"host_id": "node-a"},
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
                    "host_id": "node-a",
                    "peerRole": "attacker",
                    "peerIp": "10.66.0.99",
                    "peerHostId": "attacker",
                },
                "entities": [
                    {"kind": "network", "key": "10.66.0.99:12345->node-a:80", "role": "subject"},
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
                {"id": "e1", "from": "process:apache2", "to": "file:shell",
                 "kind": "write", "eventRefs": [], "incomplete": False},
                {"id": "e2", "from": "file:shell", "to": "process:sh",
                 "kind": "execve", "eventRefs": [], "incomplete": False},
            ],
        },
        "converge": {"method": "shortest_path", "score": 2.0, "controls": []},
    }


class MockLLM:
    """Mock LLM — 返回一个 kill_process 动作，不需要 API key。"""
    last_call_meta: dict = {}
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


class MockDispatcher:
    """Mock dispatcher — 不调 sysarmor HTTP API，模拟成功执行。"""

    def dispatch_action(self, action: dict, agent_id: str, tenant_id: str = "default") -> str:
        print(f"  [mock-dispatch] POST /responses action={action.get('tool_capability')} agent={agent_id}")
        return f"resp-mock-{os.getpid()}"

    def poll_ack(self, response_id: str, timeout: float = 60, interval: float = 2) -> dict[str, Any]:
        print(f"  [mock-dispatch] poll ack for {response_id} → executed, effect=effective")
        return {
            "response_id": response_id,
            "accepted": True,
            "executed": True,
            "unsupported": False,
            "message": "enforcement policy applied: effect=effective",
            "effect_label": "effective",
            "status": "acked",
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="STAIR sidecar runner")
    parser.add_argument("--mock", action="store_true", help="Use mock LLM + mock dispatcher")
    parser.add_argument("--live", action="store_true", help="Use real LLM + real sysarmor dispatcher")
    parser.add_argument("--kafka", action="store_true", help="Consume Incident events from Kafka (auto-trigger response loop)")
    parser.add_argument("--llm-key", default=os.getenv("RESPONSE_PLANNER_LLM_API_KEY", ""))
    parser.add_argument("--llm-url", default=os.getenv("RESPONSE_PLANNER_LLM_API_BASE_URL", ""))
    parser.add_argument("--llm-model", default=os.getenv("RESPONSE_PLANNER_LLM_MODEL", "deepseek-chat"))
    parser.add_argument("--manager-url", default=os.getenv("SYSARMOR_BASE_URL", "https://10.66.0.10:9443"))
    parser.add_argument("--manager-token", default=os.getenv("SYSARMOR_AUTH_TOKEN", ""))
    parser.add_argument("--manager-token-file", default=os.getenv("SYSARMOR_MANAGER_TOKEN_FILE", ""))
    parser.add_argument("--agent-id", default="agent-a")
    parser.add_argument("--tenant-id", default="default")
    parser.add_argument("--experience-path", default=os.getenv("EXPERIENCE_STORE_PATH", "/tmp/stair-experience.jsonl"))
    parser.add_argument("--max-steps", type=int, default=6)
    parser.add_argument("--kafka-brokers", default=os.getenv("SYSARMOR_KAFKA_BROKERS", "10.66.0.21:9092"))
    parser.add_argument("--kafka-topic", default=os.getenv("SYSARMOR_KAFKA_ARTIFACT_TOPIC", "sysarmor.data.detection.artifact.analyzed.v1"))
    parser.add_argument("--kafka-group", default="stair-sidecar")
    args = parser.parse_args()

    if not args.mock and not args.live:
        args.mock = True

    # --- 构建 LLM ---
    if args.mock:
        llm = MockLLM()
        print("[STAIR] LLM: mock")
    else:
        from stair.core.llm_backend import APIBackend
        if not args.llm_key:
            print("[ERROR] --llm-key required for --live mode")
            return 1
        llm = APIBackend(
            api_key=args.llm_key,
            base_url=args.llm_url,
            model_name=args.llm_model,
        )
        print(f"[STAIR] LLM: {args.llm_model} @ {args.llm_url}")

    # --- 构建 dispatcher ---
    if args.mock:
        dispatcher = MockDispatcher()
        print("[STAIR] dispatcher: mock")
    else:
        from stair.sidecar.dispatcher import ResponseDispatcher
        if not args.manager_token and not args.manager_token_file:
            print("[ERROR] --manager-token or --manager-token-file required for --live mode")
            return 1
        dispatcher = ResponseDispatcher(
            base_url=args.manager_url,
            token=args.manager_token,
            token_file=args.manager_token_file or None,
        )
        print(f"[STAIR] dispatcher: {args.manager_url}")

    # --- 构建 experience bridge ---
    from stair.sidecar.experience_bridge import ExperienceBridge, FlatFileExperienceProvider
    exp_bridge = ExperienceBridge(args.experience_path)
    print(f"[STAIR] experience: {args.experience_path}")

    # --- 构建 sidecar ---
    from stair.sidecar.service import StairSidecar
    sidecar = StairSidecar(
        llm=llm,
        dispatcher=dispatcher,
        experience_bridge=exp_bridge,
        experience_provider=FlatFileExperienceProvider(args.experience_path),
    )

    if args.kafka:
        # --- Kafka 模式：自动消费 Incident，触发响应循环 ---
        from stair.sidecar.incident_consumer import IncidentConsumer
        from stair.sidecar.dependency_inference import ConnectionEventFeeder
        consumer = IncidentConsumer(
            brokers=args.kafka_brokers,
            callback=lambda incident: None,
            topic=args.kafka_topic,
            group_id=args.kafka_group,
        )
        sidecar.set_consumer(consumer)
        # Dependency inference: observe network.connect events for business
        # dependency detection (feeds _fill_block_ips and SCENARIO CONTEXT).
        feeder = ConnectionEventFeeder(brokers=args.kafka_brokers)
        feeder.start()
        # Entity index: map process stable_ids to container_ids from the
        # normalize stream so Incident victim attribution lands on the
        # right container (R9 postmortem fix).
        from stair.sidecar.entity_index import EntityIndexFeeder
        EntityIndexFeeder(brokers=args.kafka_brokers).start()
        # SLA self-healing: probe monitors victim availability; watchdog
        # auto-rolls-back enforcement if business stays down too long.
        from stair.sidecar.sla_probe import get_sla_probe
        from stair.sidecar.sla_watchdog import get_sla_watchdog
        sla_probe = get_sla_probe()
        sla_probe.start()
        sla_watchdog = get_sla_watchdog()
        sla_watchdog.start()
        print(f"[STAIR] kafka: brokers={args.kafka_brokers} topic={args.kafka_topic}")
        print(f"[STAIR] starting Kafka consumer — waiting for Incidents...")
        print(f"[STAIR] (Ctrl+C to stop)")
        sidecar.start_consuming(args.agent_id, tenant_id=args.tenant_id)
        try:
            import time
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[STAIR] shutting down...")
            sidecar.stop_consuming()
        return 0

    # --- 手动模式：注入测试 Incident 并运行响应循环 ---
    incident = _webshell_incident()
    gas = sidecar.handle_incident(incident)
    print(f"[STAIR] incident: {incident['id']}")
    print(f"[STAIR] GAS: phase={gas.current_phase}, machines={len([n for n in gas.nodes.values() if n.node_type=='machine'])}, artifacts={len([n for n in gas.nodes.values() if n.node_type=='artifact'])}")

    # --- 运行响应循环 ---
    print(f"\n[STAIR] starting response loop (max_steps={args.max_steps})\n")
    results = sidecar.run_response_loop(args.agent_id, tenant_id=args.tenant_id, max_steps=args.max_steps)

    # --- 打印结果 ---
    print(f"\n[STAIR] response loop complete: {len(results)} steps\n")
    for i, step in enumerate(results, 1):
        action = step.get("action", {})
        ack = step.get("ack", {})
        effect = step.get("effect_label", "")
        exp_id = step.get("experience_id", "")
        print(f"  Step {i}:")
        print(f"    capability: {action.get('tool_capability', '?')}")
        print(f"    stage:      {action.get('stage', '?')}")
        print(f"    accepted:   {ack.get('accepted', False)}")
        print(f"    executed:   {ack.get('executed', False)}")
        print(f"    effect:     {effect}")
        print(f"    experience: {exp_id}")

    # --- 打印 GAS 最终状态 ---
    gas = sidecar.gas
    completed = gas.phase_status.get("completed", [])
    remaining = gas.phase_status.get("remaining", [])
    response_edges = [e for e in gas.edges.values() if e.edge_type == "response"]
    print(f"\n[STAIR] GAS final state:")
    print(f"  current_phase: {gas.current_phase}")
    print(f"  completed:     {completed}")
    print(f"  remaining:     {remaining}")
    print(f"  response edges: {len(response_edges)}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
