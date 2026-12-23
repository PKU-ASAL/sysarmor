from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import numpy as np

from .embeddings import build_embedder, cosine_similarity
from .schema import EFFECTIVE, HIGH_RISK, RetrievedExperience, normalize_phase
from .store import ExperienceStore, ExperienceStoreData

DEFAULT_MIN_SIMILARITY = 0.05


@dataclass(slots=True)
class ExperienceRetriever:
    store: ExperienceStore
    min_similarity: float = DEFAULT_MIN_SIMILARITY
    _data: ExperienceStoreData = field(init=False, repr=False)
    _embedder: Any = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._data: ExperienceStoreData = self.store.load()
        manifest = self._data.manifest
        backend_name = str(manifest.get("embedding_backend") or "")
        self._embedder = build_embedder(
            backend_name=backend_name,
            dim=int(manifest.get("embedding_dim") or 256),
            model_path=str(manifest.get("embedding_model_path") or ""),
            allow_fallback=backend_name in {"", "hashing_v1"},
        )

    def retrieve(
        self,
        *,
        query_text: str,
        phase: str,
        top_k: int = 3,
        attack_type: str = "",
        effect_label: str | None = None,
    ) -> list[RetrievedExperience]:
        normalized_phase = normalize_phase(phase)
        candidate_indices = [
            index
            for index, record in enumerate(self._data.records)
            if normalize_phase(record.phase) == normalized_phase
            and (effect_label is None or record.effect_label == effect_label)
        ]
        if not candidate_indices:
            return []
        query_vec = self._embedder.encode([query_text])
        scores = cosine_similarity(query_vec, self._data.vectors[candidate_indices])
        ranked: list[tuple[float, int]] = []
        attack_hint = str(attack_type or "").strip().lower()
        for offset, record_index in enumerate(candidate_indices):
            record = self._data.records[record_index]
            score = float(scores[offset])
            quality = float(record.risk_score) if record.effect_label == HIGH_RISK else float(record.progress_score)
            score += min(max(quality, 0.0), 1.0) * 0.2
            if attack_hint and attack_hint == str(record.attack_type or "").strip().lower():
                score += 0.05
            ranked.append((score, record_index))
        ranked.sort(key=lambda item: item[0], reverse=True)

        collapsed: list[RetrievedExperience] = []
        seen_signatures: set[str] = set()
        for combined_score, record_index in ranked:
            record = self._data.records[record_index]
            if record.action_signature in seen_signatures:
                continue
            seen_signatures.add(record.action_signature)
            similarity = float(
                cosine_similarity(query_vec, self._data.vectors[record_index : record_index + 1])[0]
            )
            if similarity < self.min_similarity:
                continue
            collapsed.append(
                RetrievedExperience(
                    experience_id=record.experience_id,
                    similarity_score=similarity,
                    phase=record.phase,
                    state_before_summary=record.state_before_summary,
                    action_template=record.action_template,
                    effect_summary=record.effect_summary,
                    progress_score=float(record.progress_score),
                    tool_capability=record.tool_capability,
                    attack_type=record.attack_type,
                    effect_label=record.effect_label,
                    execution_feedback_summary=record.execution_feedback_summary,
                    risk_score=float(record.risk_score),
                )
            )
            if len(collapsed) >= top_k:
                break
        return collapsed

    def retrieve_partitioned(
        self,
        *,
        query_text: str,
        phase: str,
        top_k: int = 3,
        attack_type: str = "",
    ) -> tuple[list[RetrievedExperience], list[RetrievedExperience]]:
        """Retrieve positive and negative experience sets independently.

        Keeping separate budgets prevents numerous successful examples from
        crowding out a rarer but safety-critical warning.
        """
        positive = self.retrieve(
            query_text=query_text,
            phase=phase,
            top_k=top_k,
            attack_type=attack_type,
            effect_label=EFFECTIVE,
        )
        negative = self.retrieve(
            query_text=query_text,
            phase=phase,
            top_k=top_k,
            attack_type=attack_type,
            effect_label=HIGH_RISK,
        )
        return positive, negative
