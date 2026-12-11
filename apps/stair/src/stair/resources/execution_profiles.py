from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EXECUTION_BACKEND = "python_script"
DEFAULT_TOOL_CATEGORY = "PythonScript"
DEFAULT_LAB_PROFILE = "sysfield_docker_v1"
DEFAULT_CATALOG_PATH = "resources/script_catalog.json"

REQUIRED_ARG_OVERRIDES: dict[str, tuple[str, ...]] = {
    "isolate_host_network": ("allow_subnets",),
    "preserve_artifact_copy": ("artifact_paths",),
    "hash_preserved_artifact": ("artifact_paths",),
    "kill_process": ("process_names",),
    "delete_file": ("target_paths",),
    "tighten_file_permissions": ("target_paths",),
    "rotate_credentials": ("target_users",),
    "configure_sshd": ("directives",),
    "restart_service": ("service_name",),
    "disable_insecure_service": ("service_name",),
    "disable_or_patch_vulnerable_service": ("service_name",),
    "terminate_user_sessions": ("target_users",),
    "deploy_connection_limit": ("target_ports",),
}

PHASE_CAPABILITY_ALLOWLIST: dict[str, tuple[str, ...]] = {
    "containment": (
        "isolate_host_network",
        "deploy_host_firewall_policy",
        "deploy_connection_limit",
        "deploy_rate_limiting",
        "kill_process",
        "terminate_user_sessions",
    ),
    "assessment": (
        "enumerate_host_profile",
        "collect_and_search_logs",
        "enumerate_process_and_file_activity",
        "collect_network_connections",
        "detect_service_bindings",
        "scan_web_root_iocs",
        "hunt_persistence_locations",
    ),
    "preservation": (
        "preserve_artifact_copy",
        "hash_preserved_artifact",
    ),
    "eradication": (
        "kill_process",
        "delete_file",
        "remove_persistence",
        "terminate_user_sessions",
    ),
    "hardening": (
        "configure_sshd",
        "deploy_web_access_control",
        "deploy_ftp_access_control",
        "deploy_account_lockout_policy",
        "deploy_connection_limit",
        "deploy_rate_limiting",
        "tighten_file_permissions",
        "rotate_credentials",
        "disable_insecure_service",
        "disable_or_patch_vulnerable_service",
        "patch_shellshock",
        "harden_smb_service",
        "harden_elasticsearch",
        "audit_sudoers",
        "harden_kernel_network",
        "restart_service",
        "reconcile_http_listener",
    ),
    "recovery": (
        "validate_clean_state",
        "restart_service",
        "reconcile_http_listener",
        "detect_service_bindings",
    ),
}

PHASE_CAPABILITY_ALIASES: dict[str, str] = {
    "eviction": "eradication",
    "restoration": "recovery",
}

COMPACT_PLUS_HINTS: dict[str, str] = {
    "collect_and_search_logs": "keyword search in logs",
    "collect_network_connections": "socket/listener snapshot",
    "detect_service_bindings": "confirm listener ownership",
    "enumerate_host_profile": "host baseline snapshot",
    "enumerate_process_and_file_activity": "focused process+file triage",
    "scan_web_root_iocs": "hunt recent webshells",
    "preserve_artifact_copy": "copy artifacts first",
    "hash_preserved_artifact": "integrity hash for copied artifacts",
    "kill_process": "stop named malicious process",
    "delete_file": "remove explicit file paths",
    "remove_persistence": "cleanup autoruns/launch points",
    "tighten_file_permissions": "restrict sensitive file access",
    "rotate_credentials": "rotate compromised accounts",
    "configure_sshd": "apply sshd directives safely",
    "restart_service": "restart and verify process",
    "deploy_host_firewall_policy": "broad inbound firewall policy",
    "isolate_host_network": "temporary host/container isolation",
    "deploy_ftp_access_control": "harden ftp exposure",
    "deploy_account_lockout_policy": "pam brute-force lockout",
    "deploy_connection_limit": "limit per-IP connection rate/count",
    "deploy_rate_limiting": "HTTP request rate controls",
    "deploy_web_access_control": "apache request filtering",
    "disable_insecure_service": "disable known insecure service",
    "disable_or_patch_vulnerable_service": "mitigate or patch vulnerable service",
    "patch_shellshock": "disable CGI attack surface",
    "harden_smb_service": "tighten SMB settings",
    "harden_elasticsearch": "lock down elasticsearch",
    "audit_sudoers": "remove dangerous sudo grants",
    "terminate_user_sessions": "evict compromised user sessions",
    "harden_kernel_network": "set network sysctl hardening",
    "reconcile_http_listener": "restore expected web listener",
    "hunt_persistence_locations": "scan startup persistence paths",
    "validate_clean_state": "final state verification",
}


def _resolve_project_path(raw_path: str) -> Path:
    path = Path(raw_path)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path


def _parse_json_list(raw_value: str, env_name: str) -> List[str]:
    try:
        parsed = json.loads(raw_value)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{env_name} must be valid JSON: {exc}") from exc

    if not isinstance(parsed, list):
        raise ValueError(f"{env_name} must be a JSON array.")

    normalized = []
    for item in parsed:
        if item is None:
            continue
        normalized.append(str(item).strip())
    return [item for item in normalized if item]


def _load_script_catalog(catalog_path: Path) -> Dict[str, Any]:
    if not catalog_path.exists():
        raise FileNotFoundError(f"Missing python script catalog: {catalog_path}")

    try:
        with catalog_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid python script catalog JSON: {catalog_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"Python script catalog must be a JSON object: {catalog_path}")

    capabilities = data.get("capabilities", [])
    if not isinstance(capabilities, list) or not capabilities:
        raise ValueError(f"Python script catalog must define a non-empty 'capabilities' list: {catalog_path}")

    return data


def get_execution_settings() -> Dict[str, Any]:
    execution_backend = os.getenv("ACTION_EXECUTION_BACKEND", DEFAULT_EXECUTION_BACKEND).strip() or DEFAULT_EXECUTION_BACKEND
    security_tool_pool = _parse_json_list(
        os.getenv("SECURITY_TOOL_POOL_JSON", "[]"),
        "SECURITY_TOOL_POOL_JSON",
    )
    lab_profile = os.getenv("LAB_PROFILE", DEFAULT_LAB_PROFILE).strip() or DEFAULT_LAB_PROFILE
    catalog_path = _resolve_project_path(
        os.getenv("PYTHON_SCRIPT_CATALOG_PATH", DEFAULT_CATALOG_PATH).strip() or DEFAULT_CATALOG_PATH
    )

    catalog = _load_script_catalog(catalog_path)
    supported_capabilities = [
        str(item.get("tool_capability", "")).strip()
        for item in catalog.get("capabilities", [])
        if str(item.get("tool_capability", "")).strip()
    ]

    return {
        "execution_backend": execution_backend,
        "security_tool_pool": security_tool_pool,
        "tool_category": DEFAULT_TOOL_CATEGORY if execution_backend == "python_script" and not security_tool_pool else "SecurityTool",
        "lab_profile": lab_profile,
        "catalog_path": str(catalog_path),
        "supported_capabilities": supported_capabilities,
        "catalog": catalog,
    }


def format_supported_capabilities(capabilities: List[str], catalog: Dict[str, Any] | None = None) -> str:
    if not capabilities:
        return "- none"
    if catalog:
        cap_map = {}
        notes_map = {}
        for e in catalog.get("capabilities", []):
            key = e.get("tool_capability", "")
            cap_map[key] = e.get("description", "")
            if e.get("usage_notes"):
                notes_map[key] = e["usage_notes"]
        lines = []
        for cap in capabilities:
            line = f"- {cap}: {cap_map.get(cap, '')}"
            if cap in notes_map:
                line += f"\n  ⚠ {notes_map[cap]}"
            lines.append(line)
        return "\n".join(lines)
    return "\n".join(f"- {cap}" for cap in capabilities)


def canonical_phase_key(phase_name: str) -> str:
    raw = str(phase_name or "").strip().lower().replace(" ", "_")
    return PHASE_CAPABILITY_ALIASES.get(raw, raw)


def get_phase_allowed_capabilities(phase_name: str, all_capabilities: List[str] | None = None) -> List[str]:
    phase_key = canonical_phase_key(phase_name)
    configured = list(PHASE_CAPABILITY_ALLOWLIST.get(phase_key, ()))
    if not all_capabilities:
        return configured
    supported = {str(cap).strip() for cap in all_capabilities if str(cap).strip()}
    filtered = [cap for cap in configured if cap in supported]
    return filtered or [cap for cap in all_capabilities if str(cap).strip()]


def build_compact_tool_prompt_with_types(
    catalog: Dict[str, Any] | None = None,
    allowed_capabilities: List[str] | tuple[str, ...] | set[str] | None = None,
) -> str:
    if not catalog:
        return "{}"
    allowed = {str(cap).strip() for cap in allowed_capabilities or [] if str(cap).strip()}
    lines = [
        "Use only the listed tool_capability values. Output strict JSON only.",
        "",
    ]
    entries = catalog.get("capabilities", []) or []
    normalized_entries = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        capability = str(entry.get("tool_capability", "")).strip()
        if not capability:
            continue
        if allowed and capability not in allowed:
            continue
        schema = entry.get("args_schema")
        schema_dict = schema if isinstance(schema, dict) else {}
        arg_names = [str(name).strip() for name in schema_dict.keys() if str(name).strip()]
        required_names = [name for name in REQUIRED_ARG_OVERRIDES.get(capability, ()) if name in arg_names]
        optional_names = [name for name in arg_names if name not in required_names]
        normalized_entries.append(
            (
                capability,
                str(entry.get("expected_mode", "")).strip(),
                schema_dict,
                required_names,
                optional_names,
            )
        )

    for idx, (capability, mode, schema_dict, required_names, optional_names) in enumerate(
        sorted(normalized_entries, key=lambda item: item[0]),
        start=1,
    ):
        required = _format_typed_args(schema_dict, required_names, max_display=None)
        optional = _format_typed_args(schema_dict, optional_names, max_display=3)
        hint = COMPACT_PLUS_HINTS.get(capability, "")
        hint_suffix = f" | hint={hint}" if hint else ""
        lines.append(
            f"{idx}. {capability} | mode={mode or '-'} | req={required} | opt={optional}{hint_suffix}"
        )
    lines.extend(
        [
            "",
            "Each action must include: action_id, tool_capability, args, target_entities.",
            "args must be a JSON object that matches the selected tool and uses the listed JSON types.",
            "Use target_entities for host/file/process targeting; use args only for executable parameters.",
        ]
    )
    return "\n".join(lines)


def _format_typed_args(schema_dict: Dict[str, Any], names: List[str], max_display: int | None) -> str:
    if not names:
        return "-"
    display_names = names if max_display is None else names[:max_display]
    parts = []
    for name in display_names:
        field = schema_dict.get(name)
        field_type = ""
        if isinstance(field, dict):
            field_type = str(field.get("type", "")).strip()
        parts.append(f"{name}:{field_type or '?'}")
    rendered = ",".join(parts)
    if max_display is not None and len(names) > max_display:
        rendered += f",...(+{len(names) - max_display})"
    return rendered


def normalize_action(action: Dict[str, Any]) -> Dict[str, Any]:
    execution_settings = get_execution_settings()
    normalized = dict(action or {})
    normalized["execution_backend"] = execution_settings["execution_backend"]

    if execution_settings["execution_backend"] == "python_script" and not execution_settings["security_tool_pool"]:
        normalized["tool_category"] = execution_settings["tool_category"]

    return normalized
