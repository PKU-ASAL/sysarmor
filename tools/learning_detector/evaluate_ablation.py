"""Ablation: 量化 novelty 维（scale 0 vs 3.0）对 OOD 攻击与正常样本的独得分贡献。

训练两个模型（同数据同 seed，仅 novelty_scale 不同），在采集到的带真相
Event 上分别打分，输出 novelty_count、平均 score、检出比例与 novelty 净贡献。

用法（仓库根目录，用 learning_detector 的 uv 环境）:
  uv run --project tools/learning_detector python tools/learning_detector/evaluate_ablation.py \
    --train /tmp/training.ndjson --calib /tmp/calibration.ndjson \
    --events test/.results/performance-endpoint/<RUN>-learning-only/collection-learning/events.scope.ndjson
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

from inference import natural_tokens, score_profile
from profile_dataset import read_profiles
from training import TrainingConfig, train_bundle


def is_attack(profile: dict[str, Any]) -> bool:
    binary = profile.get("binary", "")
    argv = " ".join(profile.get("argv", []))
    files = " ".join(profile.get("files", []))
    networks = " ".join(profile.get("networks", []))
    return any([
        "curl" in binary,
        "/dev/shm/x.sh" in argv,
        "/dev/shm/.beacon" in files,
        "10.66.0.99" in networks,
        "sysarmor-c2-local" in argv,
    ])


def is_workload(profile: dict[str, Any]) -> bool:
    binary = Path(profile.get("binary", "")).name
    argv = " ".join(profile.get("argv", []))
    return binary in ("sha256sum", "cp", "cat", "true") and \
        any(key in argv for key in ("sysarmor-workload", "artifact"))


def novelty_count(profile: dict[str, Any], known: set[str]) -> int:
    tokens = natural_tokens(" ".join([profile.get("binary", ""), *profile.get("argv", [])]))
    for value in [*profile.get("files", []), *profile.get("networks", [])]:
        tokens += natural_tokens(value)
    return sum(1 for token in tokens if token not in known)


def report(profiles: list[dict[str, Any]], label: str, b0: dict[str, Any], b3: dict[str, Any], known: set[str]) -> None:
    s0 = [score_profile(p, b0) for p in profiles]
    s3 = [score_profile(p, b3) for p in profiles]
    nv = [novelty_count(p, known) for p in profiles]
    t0, t3 = b0["threshold"], b3["threshold"]
    r0 = sum(s >= t0 for s in s0) / len(s0)
    r3 = sum(s >= t3 for s in s3) / len(s3)
    delta = sum(s3[i] - s0[i] for i in range(len(s3))) / len(s3)
    print(f"\n[{label}] n={len(profiles)}  threshold(0)={t0:.3f} threshold(3)={t3:.3f}")
    print(f"  平均 novelty_count = {sum(nv) / len(nv):.2f}")
    print(f"  检出率  scale=0→{r0:.3f}  scale=3→{r3:.3f}")
    print(f"  平均 score  scale=0→{sum(s0) / len(s0):.3f}  scale=3→{sum(s3) / len(s3):.3f}")
    print(f"  novelty 净贡献 Δscore = {delta:+.3f}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--train", type=Path, required=True)
    parser.add_argument("--calib", type=Path, required=True)
    parser.add_argument("--events", type=Path, required=True)
    args = parser.parse_args()

    train = read_profiles(args.train)
    calib = read_profiles(args.calib)
    b0 = train_bundle(train, calib, TrainingConfig(novelty_scale=0.0))
    b3 = train_bundle(train, calib, TrainingConfig(novelty_scale=3.0))
    known = {token["token"] for token in b3["embedding"]["tokens"]}

    profiles = read_profiles(args.events)
    attack = [p for p in profiles if is_attack(p)]
    normal = [p for p in profiles if is_workload(p)]
    print(f"攻击 profile: {len(attack)}  正常(workload 同源) profile: {len(normal)}")
    print("攻击 binary:", Counter(Path(p["binary"]).name for p in attack).most_common(6))

    report(attack, "OOD 攻击", b0, b3, known)
    report(normal, "workload 正常(训练同源)", b0, b3, known)


if __name__ == "__main__":
    main()