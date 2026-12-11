"""GAS-driven recovery-stage routing.

The router deliberately uses only planner-visible GAS facts. Evaluation-profile
checks remain hidden and are never consulted when selecting a stage or focus.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable


STAGE_ORDER = (
    "containment",
    "assessment",
    "preservation",
    "eradication",
    "hardening",
    "recovery",
)

_ALIASES = {
    "containment": "containment",
    "assessment": "assessment",
    "preservation": "preservation",
    "eviction": "eradication",
    "eradication": "eradication",
    "hardening": "hardening",
    "restoration": "recovery",
    "recovery": "recovery",
}

_DISPLAY = {
    "containment": "Containment",
    "assessment": "Assessment",
    "preservation": "Preservation",
    "eradication": "Eviction",
    "hardening": "Hardening",
    "recovery": "Restoration",
}


def normalize_stage(value: Any) -> str:
    normalized = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    return _ALIASES.get(normalized, normalized)


@dataclass(frozen=True, slots=True)
class StageRoute:
    stage: str
    recovery_focus: str
    evidence: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["evidence"] = list(self.evidence)
        return payload


class StageRouter:
    """Select the next unfinished recovery stage and a GAS-grounded focus."""

    def route(self, gas: Any, eligible_stages: Iterable[str] | None = None) -> StageRoute | None:
        if gas is None:
            return None
        allowed = {
            normalize_stage(stage)
            for stage in (eligible_stages or STAGE_ORDER)
            if normalize_stage(stage) in STAGE_ORDER
        }
        completed = {
            normalize_stage(stage)
            for stage in ((getattr(gas, "phase_status", {}) or {}).get("completed", []) or [])
        }
        declared_remaining = [
            normalize_stage(stage)
            for stage in ((getattr(gas, "phase_status", {}) or {}).get("remaining", []) or [])
        ]
        ordered = [stage for stage in declared_remaining if stage in STAGE_ORDER]
        ordered.extend(stage for stage in STAGE_ORDER if stage not in ordered)
        stage = next((item for item in ordered if item in allowed and item not in completed), None)
        if stage is None:
            return None
        evidence = self._evidence(gas, stage)
        focus = self._focus(gas, stage, evidence)
        return StageRoute(stage=_DISPLAY[stage], recovery_focus=focus, evidence=tuple(evidence))

    def _evidence(self, gas: Any, stage: str) -> list[str]:
        graph = dict(getattr(gas, "graph_state", {}) or {})
        key_by_stage = {
            "containment": ("active_risks", "attack_observations"),
            "assessment": ("attack_observations", "control_candidates", "active_risks"),
            "preservation": ("evidence_backlog", "evidence_locked_paths"),
            "eradication": ("failed_controls", "active_risks"),
            "hardening": ("control_candidates", "attack_observations", "failed_controls"),
            "recovery": ("policy_violations", "failed_controls", "validated_controls"),
        }
        evidence: list[str] = []
        for key in key_by_stage[stage]:
            raw = graph.get(key, [])
            values = raw if isinstance(raw, list) else [raw]
            for value in values:
                text = str(value).strip()
                if text and text not in evidence:
                    evidence.append(text)
                if len(evidence) >= 5:
                    return evidence
        if not evidence:
            threat = str(graph.get("threat_summary") or "").strip()
            if threat:
                evidence.append(threat)
        return evidence

    def _focus(self, gas: Any, stage: str, evidence: list[str]) -> str:
        # GAS already has phase-specific relevance scoring. Reuse its compact
        # progress note when available, without exposing hidden profile checks.
        try:
            rendered = str(gas.render_for_action_planner(stage))
        except Exception:
            rendered = ""
        for line in rendered.splitlines():
            stripped = line.strip()
            if stripped.startswith("progress_note:"):
                note = stripped.split(":", 1)[1].strip()
                if note:
                    return note
        if evidence:
            return f"Advance {_DISPLAY[stage]} for: " + "; ".join(evidence[:3])
        defaults = {
            "containment": "Reduce active attacker control and blast radius with a reversible low-impact action.",
            "assessment": "Resolve the most important unknown about affected assets and the attack mechanism.",
            "preservation": "Preserve and hash the highest-priority confirmed evidence object.",
            "eradication": "Remove a confirmed foothold, malicious artifact, or persistence mechanism.",
            "hardening": "Deploy and validate a durable control against the observed entry or replay path.",
            "recovery": "Validate clean state and restore required services without removing durable controls.",
        }
        return defaults[stage]
