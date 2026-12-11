#!/usr/bin/env python3
"""发布定向 Incident：红队第二轮在 web 节点的真实 webshell 攻击（供 STAIR 阻断）。"""
from __future__ import annotations
import sys, time
from kafka import KafkaProducer
from stair.proto.streaming.v1 import streaming_pb2
from stair.proto.signal.v1 import signal_pb2

NODE = "sysbox-lab-l3-ecommerce-node-web"
SHELLS = ["/tmp/mysql.php", "/tmp/mysqlbrute.php", "/tmp/rediscli.php", "/tmp/pcheck.php", "/tmp/recon.groovy", "/tmp/j2.groovy"]
ATTACKER = "10.204.0.250"

def build() -> bytes:
    artifact = streaming_pb2.AnalysisArtifact()
    artifact.schema_version = "sysarmor.analysis.artifact/v1"
    artifact.tenant_id = "default"
    artifact.analysis_scope_key = f"{NODE}:webshell-r2"
    artifact.observed_at_unix_nano = int(time.time_ns())

    inc = artifact.incident
    inc.id = "inc-red-r2-" + str(int(time.time()))
    inc.summary = ("Red team webshell chain on e-commerce web node: ThinkPHP RCE foothold, "
                   "www-data dropped PHP webshells in /tmp (mysql/redis pivots, brute force) "
                   "and Jenkins recon groovy scripts; pivot traffic to internal DBs and CI.")
    inc.severity = 90
    inc.mitre.extend(["T1505.003", "T1078", "T1021"])
    inc.labels["host_id"] = NODE
    inc.labels["agent_id"] = "sysbox-pool-host"
    inc.labels["scenario"] = "red-team-round2-webshell"
    inc.correlation_key = "webshell-pivot-r2"
    inc.analysis_version = "1"
    inc.conclusion_entities.append("process:php")

    s1 = inc.contributing_signals.add()
    s1.id = "sig-webshell-write"
    s1.name = "suspicious_file_write"
    s1.detector_kind = signal_pb2.DETECTOR_KIND_RULE
    s1.stage = signal_pb2.SIGNAL_STAGE_CONCLUSION
    s1.labels["host_id"] = NODE
    s1.labels["agent_id"] = "sysbox-pool-host"
    e = s1.entities.add(); e.kind = "process"; e.key = "process:php"; e.role = "subject"
    for sh in SHELLS:
        e = s1.entities.add(); e.kind = "file"; e.key = sh; e.role = "object"

    s2 = inc.contributing_signals.add()
    s2.id = "sig-pivot-connect"
    s2.name = "suspicious_network_pivot"
    s2.detector_kind = signal_pb2.DETECTOR_KIND_GRAPH
    s2.stage = signal_pb2.SIGNAL_STAGE_CONCLUSION
    s2.labels["host_id"] = NODE
    s2.labels["peerRole"] = "attacker"
    s2.labels["peerIp"] = ATTACKER
    e = s2.entities.add(); e.kind = "network"; e.key = f"{ATTACKER}->web:80"
    e = s2.entities.add(); e.kind = "process"; e.key = "process:php"; e.role = "subject"

    s3 = inc.contributing_signals.add()
    s3.id = "sig-cred-brute"
    s3.name = "credential_brute_force"
    s3.detector_kind = signal_pb2.DETECTOR_KIND_RULE
    s3.stage = signal_pb2.SIGNAL_STAGE_CONCLUSION
    s3.labels["host_id"] = NODE
    e = s3.entities.add(); e.kind = "process"; e.key = "process:php"; e.role = "subject"
    e = s3.entities.add(); e.kind = "file"; e.key = "/tmp/mysqlbrute.php"; e.role = "object"
    return artifact.SerializeToString()

def main() -> int:
    brokers = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:19092"
    topic = "sysarmor.data.detection.artifact.analyzed.v1"
    p = KafkaProducer(bootstrap_servers=brokers)
    raw = build()
    print(f"[publish] {len(raw)} bytes -> {topic}")
    p.send(topic, raw).get(timeout=10)
    p.flush(); p.close()
    print("[publish] done")
    return 0

if __name__ == "__main__":
    sys.exit(main())
