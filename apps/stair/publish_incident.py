#!/usr/bin/env python3
"""发布一个模拟 Incident 到 Kafka，触发 STAIR sidecar 响应。

构造一个 webshell 攻击的 AnalysisArtifact（含 Incident payload），
发布到 sysarmor 的 Kafka artifact topic。

用法（需在 streaming venv 或安装了 protobuf + kafka-python 的环境）：
  cd apps/stair
  PYTHONPATH=src python3 publish_incident.py
"""
from __future__ import annotations

import sys
import time

from kafka import KafkaProducer

from stair.proto.streaming.v1 import streaming_pb2
from stair.proto.signal.v1 import signal_pb2


def build_incident_artifact() -> bytes:
    """构造一个 webshell 攻击的 AnalysisArtifact protobuf。"""
    artifact = streaming_pb2.AnalysisArtifact()
    artifact.schema_version = "sysarmor.analysis.artifact/v1"
    artifact.tenant_id = "default"
    artifact.analysis_scope_key = "node-a:webshell"
    artifact.observed_at_unix_nano = int(time.time_ns())

    incident = artifact.incident
    incident.id = "inc-e2e-webshell-" + str(int(time.time()))
    incident.summary = "SysArmor detected a causal attack chain"
    incident.severity = 80
    incident.mitre.append("T1505.003")
    incident.labels["host_id"] = "node-a"
    incident.labels["agent_id"] = "agent-a"
    incident.labels["scenario"] = "webshell-upload"
    incident.correlation_key = "webshell-upload"
    incident.analysis_version = "1"

    # conclusion entities
    incident.conclusion_entities.append("process:/bin/sh")

    # contributing signals
    sig1 = incident.contributing_signals.add()
    sig1.id = "sig-file-write"
    sig1.name = "suspicious_file_write"
    sig1.detector_kind = signal_pb2.DETECTOR_KIND_RULE
    sig1.stage = signal_pb2.SIGNAL_STAGE_CONCLUSION
    sig1.labels["host_id"] = "node-a"
    sig1.labels["agent_id"] = "agent-a"
    ent1 = sig1.entities.add()
    ent1.kind = "process"
    ent1.key = "process:apache2"
    ent1.role = "subject"
    ent2 = sig1.entities.add()
    ent2.kind = "file"
    ent2.key = "/tmp/www/uploads/shell.sh"
    ent2.role = "object"

    sig2 = incident.contributing_signals.add()
    sig2.id = "sig-c2-connect"
    sig2.name = "suspicious_inbound_connection"
    sig2.detector_kind = signal_pb2.DETECTOR_KIND_GRAPH
    sig2.stage = signal_pb2.SIGNAL_STAGE_CONCLUSION
    sig2.labels["host_id"] = "node-a"
    sig2.labels["agent_id"] = "agent-a"
    sig2.labels["peerRole"] = "attacker"
    sig2.labels["peerIp"] = "10.66.0.99"
    sig2.labels["peerHostId"] = "attacker"
    ent3 = sig2.entities.add()
    ent3.kind = "network"
    ent3.key = "10.66.0.99:12345->node-a:80"
    ent3.role = "subject"

    # evidence subgraph
    node1 = incident.evidence.nodes.add()
    node1.id = "process:apache2"
    node1.kind = "process"
    node1.label = "process:apache2"
    ne1 = node1.entities.add()
    ne1.kind = "process"
    ne1.key = "process:apache2"
    ne1.role = "subject"

    node2 = incident.evidence.nodes.add()
    node2.id = "file:shell"
    node2.kind = "file"
    node2.label = "file:shell"
    ne2 = node2.entities.add()
    ne2.kind = "file"
    ne2.key = "/tmp/www/uploads/shell.sh"
    ne2.role = "object"

    edge1 = incident.evidence.edges.add()
    edge1.id = "e1"
    setattr(edge1, "from", "process:apache2")
    edge1.to = "file:shell"
    edge1.kind = "write"

    edge2 = incident.evidence.edges.add()
    edge2.id = "e2"
    setattr(edge2, "from", "file:shell")
    edge2.to = "process:sh"
    edge2.kind = "execve"

    # converge trace
    incident.converge.method = "shortest_path"
    incident.converge.score = 2.0

    return artifact.SerializeToString()


def main() -> int:
    brokers = sys.argv[1] if len(sys.argv) > 1 else "10.66.0.21:9092"
    topic = "sysarmor.data.detection.artifact.analyzed.v1"

    print(f"[publish] connecting to Kafka: {brokers}")
    producer = KafkaProducer(bootstrap_servers=brokers)

    raw = build_incident_artifact()
    print(f"[publish] AnalysisArtifact serialized: {len(raw)} bytes")

    future = producer.send(topic, raw)
    future.get(timeout=10)
    print(f"[publish] sent to topic: {topic}")

    producer.flush()
    producer.close()
    print("[publish] done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
