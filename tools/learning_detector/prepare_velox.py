#!/usr/bin/env python3
"""Train and calibrate a deterministic FeatureSchemaV4 (Velox) model bundle."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

from inference import score_profile_velox
from model_bundle import canonical, validate_bundle
from prepare_model import minimum_calibration_profiles, public_metadata, quantiles, validate_pair
from profile_dataset import read_profiles
from training import TrainingConfig
from velox_training import train_velox_bundle


def prepare(
    training: Path, calibration: Path, output: Path, target_rate: float = 0.005,
    novelty_scale: float | None = None, config: TrainingConfig | None = None,
) -> dict[str, Any]:
    metadata = validate_pair(training, calibration)
    if metadata["calibration"]["profiles"] < minimum_calibration_profiles(target_rate):
        raise ValueError(
            f"calibration requires at least {minimum_calibration_profiles(target_rate)} profiles "
            f"for target rate {target_rate}"
        )
    config = config or TrainingConfig(target_rate=target_rate)
    overrides = {}
    if config.target_rate != target_rate:
        overrides["target_rate"] = target_rate
    if novelty_scale is not None and config.novelty_scale != novelty_scale:
        overrides["novelty_scale"] = novelty_scale
    if overrides:
        config = TrainingConfig(**{**config.__dict__, **overrides})
    training_profiles = read_profiles(training)
    calibration_values = read_profiles(calibration)
    bundle = train_velox_bundle(training_profiles, calibration_values, config)
    validate_bundle(bundle)
    scores = [score_profile_velox(profile, bundle) for profile in calibration_values]
    allowed = math.floor(len(scores) * target_rate)
    candidates = sum(score >= bundle["threshold"] for score in scores)
    if candidates > allowed:
        raise ValueError("calibration candidate rate exceeds target")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(canonical(bundle) + b"\n")
    return {
        "bundle": bundle,
        "datasets": {key: public_metadata(value) for key, value in metadata.items()},
        "calibration_allowed": allowed, "calibration_candidates": candidates,
        "calibration_candidate_rate": candidates / len(scores),
        "calibration_score_quantiles": quantiles(scores),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--training", type=Path, required=True)
    parser.add_argument("--calibration", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--target-rate", type=float, default=0.005)
    parser.add_argument("--novelty-scale", type=float, default=None)
    args = parser.parse_args()
    print(json.dumps(prepare(args.training, args.calibration, args.output,
                             args.target_rate, args.novelty_scale), sort_keys=True))


if __name__ == "__main__":
    main()