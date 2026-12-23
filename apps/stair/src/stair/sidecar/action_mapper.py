"""Map STAIR Structured Response Actions to sysarmor Response Commands.

STAIR produces fine-grained capabilities (33 types); sysarmor Command uses
coarse Actions (5 types) for approval policy + destructive checks. This
module bridges the two without changing sysarmor's existing authorization
logic — Action drives policy, Capability+Args drive execution (M4/M5).
"""

from __future__ import annotations

import json
from typing import Any

_CAPABILITY_TO_ACTION: dict[str, str] = {
    "kill_process": "kill",
    "terminate_user_sessions": "kill",
    "isolate_host_network": "block",
    "disable_insecure_service": "block",
    "disable_or_patch_vulnerable_service": "block",
    "patch_shellshock": "block",
    "rotate_credentials": "block",
    "deploy_host_firewall_policy": "block",
    "deploy_connection_limit": "block",
    "deploy_rate_limiting": "block",
    "configure_sshd": "block",
    "deploy_web_access_control": "block",
    "deploy_ftp_access_control": "block",
    "deploy_account_lockout_policy": "block",
    "harden_smb_service": "block",
    "harden_elasticsearch": "block",
    "audit_sudoers": "block",
    "harden_kernel_network": "block",
    "restart_service": "block",
    "reconcile_http_listener": "block",
    "delete_file": "quarantine",
    "remove_persistence": "quarantine",
    "tighten_file_permissions": "quarantine",
    "enumerate_host_profile": "collect",
    "collect_and_search_logs": "collect",
    "enumerate_process_and_file_activity": "collect",
    "collect_network_connections": "collect",
    "detect_service_bindings": "collect",
    "scan_web_root_iocs": "collect",
    "hunt_persistence_locations": "collect",
    "preserve_artifact_copy": "collect",
    "hash_preserved_artifact": "collect",
    "validate_clean_state": "collect",
}

_OBSERVE_STAGES = {"assessment", "preservation"}


def map_action(stair_action: dict[str, Any]) -> dict[str, Any]:
    """Convert a STAIR action dict to a sysarmor Response Command payload.

    Returns a dict with: action, capability, args, target, mode, reason.
    """
    capability = str(stair_action.get("tool_capability") or "").strip()
    action = _CAPABILITY_TO_ACTION.get(capability, "collect")
    stage = str(stair_action.get("stage") or "").strip().lower()
    mode = "observe" if stage in _OBSERVE_STAGES else "enforce"
    target_entities = stair_action.get("target_entities") or []
    target = _target_string(target_entities)
    return {
        "action": action,
        "capability": capability,
        "args": stair_action.get("args") or {},
        "target": target,
        "mode": mode,
        "reason": str(stair_action.get("description") or capability),
    }


def _target_string(entities: list[Any]) -> str:
    """Serialize target_entities to a compact JSON string for the Target field."""
    if not entities:
        return ""
    if isinstance(entities, list):
        return json.dumps(entities, ensure_ascii=False)
    return str(entities)
