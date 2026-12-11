#!/usr/bin/env python3
"""End-to-end Velox baseline evaluation against a scenario's ground truth.

Rebuilds processes from recorded events, scores each with the Velox bundle
(the endpoint path), promotes the endpoint candidates, feeds them through the
cloud VeloxDetector (incremental P95 threshold), and compares the cloud
conclusions against the scenario's attack processes.

Run with the streaming environment (provides gRPC/protobuf) and the
learning-detector modules on PYTHONPATH (inference/model_bundle are pure
Python and do not need torch):

    apps/streaming/.venv/bin/python tools/velox/eval.py \
      BUNDLE EVAL_EVENTS EVAL_TRUTH
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools/learning_detector"))
sys.path.insert(0, str(REPO / "apps/streaming/src"))

from inference import score_profile_velox  # noqa: E402
from profile_dataset import field, new_profile, update_behavior, update_identity  # noqa: E402

from packages.contracts.proto.signal.v1 import signal_pb2  # noqa: E402
from streaming.detectors.contracts import DetectorDelta, DetectorInputs  # noqa: E402
from streaming.detectors.velox.detector import VeloxDetector  # noqa: E402


def load_events(path):
    for line in open(path, encoding="utf-8", errors="ignore"):
        line = line.strip()
        if not line:
            continue
        value = json.loads(line)
        yield value.get("event", value)


def match_rule(record, rule):
    if record.get("behavior") != rule.get("behavior"):
        return False
    proc = record.get("subjectProc") or {}
    obj = record.get("object") or {}
    binary = proc.get("binary") or ""
    argv0 = (proc.get("argv") or [""])[0]
    path = obj.get("filePath") or ""
    sock = obj.get("socketAddr") or ""
    checks = {
        "binary_contains": lambda v: v in binary or v in argv0,
        "binary_equals": lambda v: binary == v or argv0 == v,
        "socket_contains": lambda v: v in sock,
        "path_equals": lambda v: path == v,
        "path_prefix": lambda v: path.startswith(v),
        "path_contains": lambda v: v in path,
    }
    return all(fn(rule[key]) for key, fn in checks.items() if key in rule)


def read_profiles(events):
    profiles = {}
    for event in events:
        subject = field(event, "subjectProc", "subject_proc") or {}
        stable_id = str(field(subject, "stableId", "stable_id") or "").strip()
        if not stable_id:
            continue
        agent_id = str(field(event, "agentId", "agent_id") or "").strip()
        profile = profiles.setdefault((agent_id, stable_id), new_profile(stable_id, agent_id))
        update_identity(profile, subject, event)
        update_behavior(profile, event)
    return list(profiles.values())


def candidate_signal(stable_id, score, event_refs, lineage, digest):
    signal = signal_pb2.Signal(
        id=f"velox-cand-{stable_id}", name="velox_anomaly",
        where=signal_pb2.SIGNAL_WHERE_ENDPOINT, stage=signal_pb2.SIGNAL_STAGE_CANDIDATE,
        detector_kind=signal_pb2.DETECTOR_KIND_MODEL, base_risk=min(100, max(1, int(score * 20))),
        local_rarity=score, lineage_id=lineage,
        model_ref="model:process-profile-velox", model_version="1",
        model_digest=digest, feature_schema="FeatureSchemaV4",
    )
    signal.entities.append(signal_pb2.EntityRef(kind="process", key=stable_id, role="subject"))
    signal.event_refs.extend(event_refs)
    return signal


def evaluate(bundle_path, eval_events_path, eval_truth_path):
    bundle = json.loads(Path(bundle_path).read_text())
    threshold = bundle["threshold"]
    digest = bundle["model_digest"]
    rules = json.loads(Path(eval_truth_path).read_text())

    eval_events = list(load_events(eval_events_path))
    attack = {}
    for event in eval_events:
        for rule in rules:
            if match_rule(event, rule):
                sid = (event.get("subjectProc") or {}).get("stableId", "")
                if sid:
                    attack.setdefault(sid, set()).add(rule["id"])
                break
    attack_procs = set(attack)

    candidates = []
    for profile in read_profiles(eval_events):
        score = score_profile_velox(profile, bundle)
        if score >= threshold:
            candidates.append((profile["stable_id"], score, profile.get("event_refs", []), profile["lineage_id"]))
    candidates.sort(key=lambda item: item[0])

    detector = VeloxDetector()
    endpoint = 0
    conclusions = []
    state = b""
    for sid, score, refs, lineage in candidates:
        if not refs:
            continue
        endpoint += 1
        signal = candidate_signal(sid, score, refs, lineage, digest)
        result = detector.analyze(DetectorInputs(
            signals=(signal,), detector_state=state,
            delta=DetectorDelta(new_signals=(signal,)),
        ))
        state = result.state_update
        for finding in result.findings:
            conclusions.append(finding.signal_refs[0].removeprefix("velox-cand-") if finding.signal_refs else "")

    tp = set(conclusions) & attack_procs
    fp = set(conclusions) - attack_procs
    fn = attack_procs - set(conclusions)
    precision = len(tp) / len(conclusions) if conclusions else 0.0
    recall = len(tp) / len(attack_procs) if attack_procs else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    return {
        "threshold": threshold, "endpoint_candidates": endpoint,
        "cloud_conclusions": len(conclusions), "attack_processes": len(attack_procs),
        "tp": sorted(tp), "fp_count": len(fp), "fn": sorted(fn),
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
    }


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: eval.py BUNDLE EVAL_EVENTS EVAL_TRUTH")
    print(json.dumps(evaluate(sys.argv[1], sys.argv[2], sys.argv[3]), indent=2, ensure_ascii=False))