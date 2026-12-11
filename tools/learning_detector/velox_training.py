"""Offline Velox behaviour-classification training (FeatureSchemaV4).

Velox (USENIX Security 2025) predicts the "edge type" of an entity's behaviour
and flags prediction error as anomaly. On the endpoint this becomes a bounded
behaviour-distribution classifier: the process vector (same FastText embedding
as the VAE model) is projected by a single linear head into per-behaviour
logits, and the cross-entropy between the predicted and the observed behaviour
distribution is the anomaly score.
"""

from __future__ import annotations

from typing import Any

import torch

from inference import profile_vector, score_profile_velox
from model_bundle import PREPROCESSOR, SCHEMA_VELOX, float32, refresh_digests
from training import (
    TrainingConfig,
    calibrated_threshold,
    idf_weights,
    input_dimension,
    quantize,
    train_fasttext,
)

BEHAVIOR_VOCAB = (
    "file.chmod",
    "file.open",
    "file.read",
    "file.write",
    "network.connect",
    "process.exec",
    "process.exit",
    "process.fork",
)


class BehaviorClassifier(torch.nn.Module):
    def __init__(self, inputs: int, outputs: int):
        super().__init__()
        self.linear = torch.nn.Linear(inputs, outputs)

    def forward(self, values: torch.Tensor) -> torch.Tensor:
        return self.linear(values)


def train_velox_bundle(
    training: list[dict[str, Any]], calibration: list[dict[str, Any]], config: TrainingConfig
) -> dict[str, Any]:
    if not training or not calibration:
        raise ValueError("training and calibration profiles are required")
    training = [profile for profile in training if str(profile.get("binary", "")).strip()]
    if not training:
        raise ValueError("training profiles contain no process binary")
    embedding = train_fasttext(training, config)
    rarity_maps = idf_weights(training)
    bundle = velox_base_bundle(embedding, rarity_maps, config)
    vectors = [profile_vector(profile, bundle) for profile in training]
    targets = behavior_targets(training)
    bundle["classifier"] = train_classifier(vectors, targets, config)
    scores = [score_profile_velox(profile, bundle) for profile in calibration]
    bundle["threshold"] = calibrated_threshold(scores, config.target_rate)
    return refresh_digests(bundle)


def behavior_targets(profiles: list[dict[str, Any]]) -> list[list[float] | None]:
    targets: list[list[float] | None] = []
    for profile in profiles:
        counts = profile.get("behavior_counts", {})
        total = sum(int(counts.get(name, 0)) for name in BEHAVIOR_VOCAB)
        if total <= 0:
            targets.append(None)
            continue
        targets.append([float32(counts.get(name, 0) / total) for name in BEHAVIOR_VOCAB])
    return targets


def train_classifier(
    vectors: list[list[float]], targets: list[list[float] | None], config: TrainingConfig
) -> dict[str, Any]:
    pairs = [(vector, target) for vector, target in zip(vectors, targets) if target is not None]
    if len(pairs) < 2:
        raise ValueError("training profiles contain fewer than two behaviour observations")
    torch.manual_seed(config.seed)
    torch.use_deterministic_algorithms(True)
    model = BehaviorClassifier(input_dimension(config), len(BEHAVIOR_VOCAB)).cpu()
    optimizer = torch.optim.Adam(model.parameters(), lr=0.01)
    values = torch.tensor([vector for vector, _ in pairs], dtype=torch.float32)
    expected = torch.tensor([target for _, target in pairs], dtype=torch.float32)
    for _ in range(config.epochs):
        optimizer.zero_grad()
        logits = model(values)
        loss = cross_entropy(logits, expected)
        loss.backward()
        optimizer.step()
    return export_classifier(model, config)


def cross_entropy(logits: torch.Tensor, target: torch.Tensor) -> torch.Tensor:
    logsumexp = torch.logsumexp(logits, dim=1)
    return torch.mean(logsumexp - (target * logits).sum(dim=1))


def export_classifier(model: BehaviorClassifier, config: TrainingConfig) -> dict[str, Any]:
    return {
        "input_dimension": input_dimension(config),
        "output_dimension": len(BEHAVIOR_VOCAB),
        "weights": quantize(model.linear.weight),
        "bias": quantize(model.linear.bias),
    }


def velox_base_bundle(
    embedding: dict[str, Any], rarity: dict[str, Any], config: TrainingConfig
) -> dict[str, Any]:
    return {
        "model_ref": "model:process-profile-velox", "model_version": "1", "model_digest": "",
        "feature_schema": SCHEMA_VELOX, "preprocessor_version": PREPROCESSOR, "embedding": embedding,
        "rarity": {
            "default_file": rarity["default_file"], "default_network": rarity["default_network"],
            "files": [{"value": value, "weight": weight} for value, weight in rarity["files"].items()],
            "networks": [{"value": value, "weight": weight} for value, weight in rarity["networks"].items()],
        },
        "novelty": {"scale": config.novelty_scale},
        "behavior_vocab": list(BEHAVIOR_VOCAB),
        "classifier": empty_classifier(config),
        "stability": {"default": 1.0, "processes": []},
        "threshold": 0.0, "payload_digest": "",
    }


def empty_classifier(config: TrainingConfig) -> dict[str, Any]:
    input_dim, output_dim = input_dimension(config), len(BEHAVIOR_VOCAB)
    return {
        "input_dimension": input_dim, "output_dimension": output_dim,
        "weights": [0.0] * (output_dim * input_dim), "bias": [0.0] * output_dim,
    }