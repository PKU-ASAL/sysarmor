#!/usr/bin/env python3
"""Train a Velox behaviour-classification bundle from recorded canonical events.

The benchmark recordings interleave benign workload with a small number of
attack events. This entrypoint strips the attack events matching a scenario's
ground-truth rules, rebuilds the benign process profiles, splits them into
training and calibration halves, and trains a FeatureSchemaV4 (Velox) bundle.

Run with the learning-detector environment (provides torch/gensim):

    cd tools/learning_detector && uv run python ../velox/train.py \
      TRAIN_EVENTS TRAIN_TRUTH OUTPUT
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools/learning_detector"))

from model_bundle import canonical  # noqa: E402
from profile_dataset import field, new_profile, update_behavior, update_identity  # noqa: E402
from training import TrainingConfig  # noqa: E402
from velox_training import train_velox_bundle  # noqa: E402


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


def split(profiles):
    ordered = sorted(profiles, key=lambda profile: profile["stable_id"])
    mid = len(ordered) // 2
    return ordered[:mid], ordered[mid:]


def train(train_events_path, train_truth_path, output_path):
    rules = json.loads(Path(train_truth_path).read_text())
    events = [event for event in load_events(train_events_path)
              if not any(match_rule(event, rule) for rule in rules)]
    training, calibration = split(read_profiles(events))
    bundle = train_velox_bundle(training, calibration, TrainingConfig(target_rate=0.005))
    Path(output_path).write_bytes(canonical(bundle) + b"\n")
    print(json.dumps({
        "output": output_path, "model_digest": bundle["model_digest"],
        "threshold": bundle["threshold"],
        "training_profiles": len(training), "calibration_profiles": len(calibration),
    }))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: train.py TRAIN_EVENTS TRAIN_TRUTH OUTPUT")
    train(sys.argv[1], sys.argv[2], sys.argv[3])