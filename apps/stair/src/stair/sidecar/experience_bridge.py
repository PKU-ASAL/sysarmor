"""Experience bridge: record execution outcomes to the Experience Store.

Writes (incident_state, stage, action, effect_label, feedback) tuples as
ExperienceRecord entries to a JSONL store, enabling future retrieval by
the Stage-Specialized Agent Planner.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from stair.experience.schema import (
    EFFECTIVE,
    HIGH_RISK,
    SCHEMA_VERSION,
    ExperienceRecord,
    normalize_phase,
    text_digest,
    utc_now_iso,
)


class ExperienceBridge:
    """Append-only experience recorder for the STAIR response loop."""

    def __init__(self, store_path: str | Path) -> None:
        self._path = Path(store_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        gas: Any,
        action: dict[str, Any],
        ack: dict[str, Any],
        effect_label: str = "",
        incident_id: str = "",
    ) -> str:
        """Write one experience record. Returns the experience_id."""
        record = self._build_record(gas, action, ack, effect_label, incident_id)
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")
        return record.experience_id

    def _build_record(
        self,
        gas: Any,
        action: dict[str, Any],
        ack: dict[str, Any],
        effect_label: str,
        incident_id: str,
    ) -> ExperienceRecord:
        phase = normalize_phase(action.get("stage") or getattr(gas, "current_phase", "containment"))
        state_summary = self._gas_summary(gas, phase)
        capability = str(action.get("tool_capability", ""))
        args = action.get("args", {})
        target_entities = action.get("target_entities", [])
        action_signature = f"{capability}:{text_digest(json.dumps(args, sort_keys=True), limit=16)}"
        resolved_label = normalize_effect_label(effect_label, ack)
        return ExperienceRecord(
            experience_id=self._generate_id(incident_id, action_signature),
            schema_version=SCHEMA_VERSION,
            lab_id=str(incident_id or ""),
            source_run_id="stair_sidecar",
            incident_type_text=str(getattr(gas, "graph_state", {}).get("threat_summary", "")),
            attack_type="",
            phase=phase,
            state_before_summary=state_summary,
            state_query_text=state_summary,
            state_fingerprint={"phase": phase, "capability": capability},
            tool_capability=capability,
            action_template=str(action.get("description", "")),
            action_args=args,
            target_entities=target_entities,
            action_signature=action_signature,
            effect_summary=ack.get("message", "") or (
                "execution failed" if resolved_label == HIGH_RISK else "executed"
            ),
            progress_score=1.0 if resolved_label == EFFECTIVE else 0.0,
            primary_phase_completed=False,
            created_at=utc_now_iso(),
            effect_label=resolved_label,
            execution_feedback_summary=ack.get("message", "") or (
                "execution failed" if resolved_label == HIGH_RISK else "executed"
            ),
            risk_score=1.0 if resolved_label == HIGH_RISK else 0.0,
        )

    def _gas_summary(self, gas: Any, phase: str) -> str:
        try:
            return str(gas.render_for_action_planner(phase))[:500]
        except Exception:
            return ""

    def _generate_id(self, incident_id: str, action_signature: str) -> str:
        raw = f"{incident_id}:{action_signature}:{utc_now_iso()}"
        return "exp-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def normalize_effect_label(effect_label: str, ack: dict) -> str:
    """Resolve the stored experience label from the ack effect token.

    The agent ack carries an effect= token parsed by dispatcher
    _enrich_with_effect (effective / ineffective). A loaded-but-never-fired
    policy (observed_kills=0) is a semantic dud and must land in the
    negative partition, so an explicit ineffective label overrides a
    truthy executed flag. Empty tokens fall back to the executed flag.
    """
    label = (effect_label or "").strip().lower()
    if label == "effective":
        return EFFECTIVE
    if label in {"ineffective", "high_risk"}:
        return HIGH_RISK
    return EFFECTIVE if ack.get("executed") else HIGH_RISK


class FlatFileExperienceProvider:
    """Duck-typed experience context provider over the bridge's flat JSONL.

    Reads the store on every call so externally corrected records and fresh
    outcomes reach the planner without restarts. Implements the
    build_prompt_context interface expected by planner_service.
    """

    def __init__(self, store_path: str | Path, top_k: int = 4) -> None:
        self._path = Path(store_path)
        self._top_k = int(top_k)

    def _load(self) -> list[dict[str, Any]]:
        try:
            with self._path.open("r", encoding="utf-8") as handle:
                return [json.loads(line) for line in handle if line.strip()]
        except Exception:
            return []

    def build_prompt_context(self, *, gas: Any, phase_name: str, incident_type: str = "", attack_type: str = "") -> str:
        records = self._load()
        negative = [r for r in records if r.get("effect_label") == "high_risk"][-self._top_k:]
        positive = [r for r in records if r.get("effect_label") == EFFECTIVE][-self._top_k:]
        if not negative and not positive:
            return "None."
        lines: list[str] = []
        if negative:
            lines.append("Negative experiences (HIGH_RISK outcomes; treat these as safety constraints):")
            for index, item in enumerate(negative, start=1):
                lines.append(f"{index}. Risky action to avoid/adapt:")
                lines.append(f"   capability: {item.get('tool_capability', '')}")
                lines.append(f"   action: {str(item.get('action_template', ''))[:220]}")
                lines.append(f"   Feedback: {str(item.get('execution_feedback_summary', ''))[:300]}")
        if positive:
            if lines:
                lines.append("")
            lines.append("Positive experiences (validated; adapt to the current GAS):")
            for index, item in enumerate(positive, start=1):
                lines.append(f"{index}. Referenced action:")
                lines.append(f"   capability: {item.get('tool_capability', '')}")
                lines.append(f"   action: {str(item.get('action_template', ''))[:220]}")
                lines.append(f"   Feedback: {str(item.get('execution_feedback_summary', ''))[:300]}")
        return "\n".join(lines)
