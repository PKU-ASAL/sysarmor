from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .prompt_builder import build_experience_prompt
from .retriever import DEFAULT_MIN_SIMILARITY, ExperienceRetriever
from .schema import normalize_phase, truncate_text
from .store import ExperienceStore


class ExperienceContextProvider:
    def __init__(
        self,
        db_path: str | Path,
        top_k: int = 3,
        min_similarity: float = DEFAULT_MIN_SIMILARITY,
    ):
        self.db_path = Path(db_path)
        self.top_k = int(top_k)
        self.min_similarity = float(min_similarity)
        self.retriever = ExperienceRetriever(
            ExperienceStore(self.db_path),
            min_similarity=self.min_similarity,
        )

    def build_prompt_context(
        self,
        *,
        gas: Any,
        phase_name: str,
        incident_type: str,
        attack_type: str = "",
    ) -> str:
        if gas is None:
            return "None."
        try:
            gas_render = gas.render_for_action_planner(phase_name)
            exact_values = gas.exact_values_summary(phase_name)
        except Exception:
            return "None."
        query_text = "\n".join(
            [
                f"Phase: {normalize_phase(phase_name)}",
                f"IncidentType: {truncate_text(incident_type, 220)}",
                f"AttackType: {truncate_text(attack_type, 120)}",
                gas_render,
                exact_values,
            ]
        )
        positive, negative = self.retriever.retrieve_partitioned(
            query_text=query_text,
            phase=phase_name,
            attack_type=attack_type,
            top_k=self.top_k,
        )
        return build_experience_prompt(positive, negative)
