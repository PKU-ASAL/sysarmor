"""GAS updater: apply execution feedback to the Graph-as-State.

Bridges sysarmor's response ack (accepted/executed/effect) to STAIR's
infer_delta_from_action_result + apply_action_delta, producing an updated
GASState for the next planning step.
"""

from __future__ import annotations

import json
from typing import Any

from stair.core.gas_state import GASState, infer_delta_from_action_result


def update_gas(
    gas: GASState,
    action: dict[str, Any],
    ack: dict[str, Any],
    effect_label: str = "",
) -> GASState:
    """Apply execution feedback to GAS and return the updated state.

    Phase progression: the sidecar has no separate PhaseJudge, so a phase is
    judged complete here when an action planned for that phase executed
    effectively (accepted + executed + not marked ineffective). Failed or
    dud actions keep the phase open for retry, and apply_action_delta
    advances current_phase / remaining accordingly.
    """
    action_result = _build_action_result(action, ack, effect_label)
    delta = infer_delta_from_action_result(action_result, gas)
    if not delta:
        return gas
    if _phase_goal_met(action, ack, effect_label):
        stage = _canonical_phase(action.get("stage") or gas.current_phase)
        completed = list(delta.get("completed_phases") or [])
        if stage and stage not in completed:
            completed.append(stage)
            delta["completed_phases"] = completed
    return gas.apply_action_delta(delta)


def _phase_goal_met(action: dict[str, Any], ack: dict[str, Any], effect_label: str) -> bool:
    if not ack.get("accepted"):
        return False
    if effect_label == "ineffective":
        return False
    # Read-only capabilities (assessment collection etc.) are acknowledged
    # observe-only by the agent in this deployment; acceptance counts as
    # the phase intent being addressed, otherwise those phases can never
    # complete and the loop burns all steps retrying them.
    if ack.get("observe_only"):
        return True
    return bool(ack.get("executed"))


def _canonical_phase(value: str) -> str:
    stripped = str(value or "").strip().lower().replace(" ", "_")
    return stripped


def _build_action_result(
    action: dict[str, Any],
    ack: dict[str, Any],
    effect_label: str,
) -> dict[str, Any]:
    """Construct the action_result dict expected by infer_delta_from_action_result."""
    status = "success" if ack.get("accepted") and ack.get("executed", True) else "failed"
    if effect_label == "ineffective":
        status = "failed"
    return {
        "tool_capability": action.get("tool_capability", ""),
        "phase_name": action.get("stage", ""),
        "status": status,
        "stdout": _build_stdout(action, ack, effect_label),
        "llm_args": action.get("args", {}),
        "effect_label": effect_label,
        "execution_feedback_summary": ack.get("message", ""),
    }


def _build_stdout(action: dict[str, Any], ack: dict[str, Any], effect_label: str) -> str:
    """Emit a JSON stdout payload matching STAIR script emit_result convention."""
    payload = {
        "script_id": action.get("tool_capability", ""),
        "container_name": "",
        "status": "success" if ack.get("accepted") else "failed",
        "details": {
            "effect_label": effect_label,
            "ack_message": ack.get("message", ""),
        },
    }
    return json.dumps(payload, ensure_ascii=False)
