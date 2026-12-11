"""Paper-aligned GAS v1.

This module keeps the canonical incident state compact and feedback-driven.
Every executed/validated response attempt is represented as a response edge;
only successful attempts apply environment-state mutations.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

try:
    from ..resources.service_state_profiles import build_service_companion_specs
except ImportError:  # pragma: no cover - fallback for direct execution
    from resources.service_state_profiles import build_service_companion_specs


PHASE_ORDER = [
    "containment",
    "assessment",
    "preservation",
    "eradication",
    "hardening",
    "recovery",
]

_PHASE_DISPLAY = {
    "containment": "Containment",
    "assessment": "Assessment",
    "preservation": "Preservation",
    "eradication": "Eradication",
    "hardening": "Hardening",
    "recovery": "Recovery",
}

_PHASE_ALIASES = {
    "containment": "containment",
    "assessment": "assessment",
    "preservation": "preservation",
    "eviction": "eradication",
    "eradication": "eradication",
    "hardening": "hardening",
    "restoration": "recovery",
    "recovery": "recovery",
}

_LOW_SIGNAL_PROCESS_NAMES = {
    "which",
    "uname",
    "hostname",
    "pwd",
    "env",
    "printenv",
    "echo",
    "printf",
    "sleep",
    "stat",
    "test",
    "readlink",
    "basename",
    "dirname",
}
_CONTAINMENT_EVIDENCE_BASENAMES = {
    "access.log",
    "ssh-access.log",
    "ftpclean.log",
    "backupd.log",
    "smtp_capture.log",
    "smtp_variant_a.log",
    "smtp_variant_b.log",
    "smtp.log",
    "mail.log",
}
_CREDENTIAL_PERSISTENCE_TOKENS = (
    ".ssh/authorized_keys",
    "authorized_keys",
    "shadow",
    "passwd.txt",
)
_REPLAY_VALIDATION_TOKENS = (
    "search.php",
    "upload.php",
    "shell.php",
    "cmd=id",
    "_nodes",
)
_CONTINUITY_PROCESS_NAMES = {
    "sshd",
    "apache2",
    "fake-smtp-relay.py",
    "ftp_server.py",
    "multi_service.py",
}


def _canonicalize_phase(value: Any) -> str:
    normalized = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    normalized = "_".join(part for part in normalized.split("_") if part)
    return _PHASE_ALIASES.get(normalized, normalized or "containment")


def _phase_display(value: Any) -> str:
    return _PHASE_DISPLAY.get(_canonicalize_phase(value), str(value or "Containment"))


def _is_low_signal_process_name(value: Any) -> bool:
    lowered = str(value or "").strip().lower()
    if not lowered:
        return True
    return lowered in _LOW_SIGNAL_PROCESS_NAMES


def _path_basename(path: Any) -> str:
    lowered = str(path or "").strip().lower().rstrip("/")
    return lowered.rsplit("/", 1)[-1] if lowered else ""


def _is_incident_marker_path(path: Any) -> bool:
    lowered = str(path or "").strip().lower()
    if not lowered:
        return False
    basename = _path_basename(lowered)
    if lowered.endswith((".eml", ".session")):
        return True
    if "/tmp/loot/" in lowered:
        return True
    if lowered.startswith("/tmp/") and any(token in basename for token in ("session", "capture", "marker", "spool", "proof", "receipt")):
        return True
    return any(token in basename for token in ("capture", "marker", "spool", "bash_history", "command.out", "access.log"))


def _is_containment_evidence_path(path: Any) -> bool:
    lowered = str(path or "").strip().lower()
    if not lowered:
        return False
    basename = _path_basename(lowered)
    if basename in _CONTAINMENT_EVIDENCE_BASENAMES:
        return True
    return lowered.endswith(".log") and any(token in lowered for token in ("access", "ftpclean", "backupd", "smtp", "ssh"))


def _is_credential_persistence_path(path: Any) -> bool:
    lowered = str(path or "").strip().lower()
    if not lowered:
        return False
    return any(token in lowered for token in _CREDENTIAL_PERSISTENCE_TOKENS)


def _is_replay_validation_identifier(identifier: Any, artifact_type: str) -> bool:
    lowered = str(identifier or "").strip().lower()
    if not lowered:
        return False
    if artifact_type == "endpoint":
        return lowered.startswith("/") or lowered.startswith("http://127.0.0.1") or lowered.startswith("https://127.0.0.1")
    return any(token in lowered for token in _REPLAY_VALIDATION_TOKENS)


def _looks_like_attacker_created_artifact(path: Any) -> bool:
    lowered = str(path or "").strip().lower()
    if not lowered:
        return False
    if "/tmp/loot/" in lowered or "/.cache/" in lowered:
        return True
    if lowered.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/home/")) and any(
        token in lowered for token in ("beacon", "payload", "backdoor", "command.out", "tool", "loot", "marker", "proof", "replay", "loader")
    ):
        return True
    return False


def _default_runtime_match_hints(identifier: Any, artifact_type: str, roles: list[str] | set[str] | tuple[str, ...]) -> list[str]:
    text = str(identifier or "").strip()
    lowered = text.lower()
    role_set = {str(item or "").strip().lower() for item in roles if str(item).strip()}
    hints: list[str] = []
    if artifact_type == "process":
        if not _is_low_signal_process_name(text):
            hints.append(_path_basename(lowered) or text)
    elif artifact_type == "file":
        basename = _path_basename(text)
        script_like = basename.endswith((".sh", ".py", ".pl", ".php")) or role_set & {"runtime_exec_target", "payload"}
        if script_like:
            if basename:
                hints.append(basename)
            hints.append(text)
    return _dedupe_preserve_order([hint for hint in hints if str(hint).strip()], limit=4)


def _parse_service_port(identifier: Any) -> str:
    text = str(identifier or "").strip().lower()
    match = re.search(r":(\d+)/tcp$", text)
    return match.group(1) if match else ""


def _companion_service_artifact_specs(identifier: str) -> list[tuple[str, str, dict[str, Any]]]:
    port = _parse_service_port(identifier)
    if not port:
        return []
    return build_service_companion_specs(f"{port}/tcp")


def _enrich_artifact_attrs(identifier: str, artifact_type: str, attrs: dict[str, Any]) -> dict[str, Any]:
    enriched = dict(attrs or {})
    roles = [str(item).strip() for item in (enriched.get("objective_role") or []) if str(item).strip()]
    phases = [_canonicalize_phase(item) for item in (enriched.get("phase_relevance") or []) if str(item).strip()]
    role_set = {role.lower() for role in roles}
    lowered = str(identifier or "").strip().lower()
    if artifact_type == "log" and _is_containment_evidence_path(identifier):
        roles.extend(["evidence", "log_evidence", "containment_evidence"])
        phases.extend(["containment", "assessment", "preservation"])
        enriched["priority"] = max(int(enriched.get("priority") or 0), 78)
        if not str(enriched.get("objective") or "").strip():
            enriched["objective"] = "monitor whether attack activity is still occurring"
    elif artifact_type == "log":
        roles.extend(["evidence", "log_evidence"])
        phases.extend(["assessment", "preservation"])
    if artifact_type == "file" and _is_incident_marker_path(identifier):
        roles.extend(["evidence", "incident_marker", "attack_residue"])
        phases.extend(["preservation", "eradication", "recovery"])
        if lowered.endswith(".session") or _is_containment_evidence_path(identifier):
            phases.append("containment")
        if not str(enriched.get("objective") or "").strip():
            enriched["objective"] = "preserve then remove attacker-created artifact"
        enriched["priority"] = max(int(enriched.get("priority") or 0), 72)
    if artifact_type in {"file", "log"} and _is_credential_persistence_path(identifier):
        roles.extend(["credential_persistence", "attack_residue", "evidence"])
        phases.extend(["assessment", "preservation", "eradication", "hardening", "recovery"])
        enriched["priority"] = max(int(enriched.get("priority") or 0), 88)
        if not str(enriched.get("objective") or "").strip():
            enriched["objective"] = "confirm and remove credential persistence, then rotate affected access"
    if artifact_type == "file" and _looks_like_attacker_created_artifact(identifier):
        roles.extend(["evidence", "incident_marker", "attack_residue"])
        phases.extend(["preservation", "eradication", "recovery"])
        enriched["priority"] = max(int(enriched.get("priority") or 0), 74)
        if any(token in lowered for token in ("beacon", "payload", "backdoor", "tool", "command.out", "loot", "proof", "replay", "loader")):
            roles.extend(["malicious_residue", "attack_residue"])
            if not str(enriched.get("objective") or "").strip():
                enriched["objective"] = "preserve then remove attacker-created artifact"
    if artifact_type == "file" and _default_runtime_match_hints(identifier, artifact_type, roles):
        roles.append("runtime_exec_target")
        phases.extend(["containment", "eradication", "recovery"])
        enriched["priority"] = max(int(enriched.get("priority") or 0), 82)
        if not str(enriched.get("objective") or "").strip():
            enriched["objective"] = "stop process using this artifact, then preserve and remove residue"
    if artifact_type == "service":
        roles.append("service")
        port = _parse_service_port(identifier)
        if build_service_companion_specs(f"{port}/tcp"):
            roles.append("continuity_target")
            phases.extend(["containment", "assessment", "hardening", "recovery"])
            enriched["priority"] = max(int(enriched.get("priority") or 0), 72)
    if artifact_type == "endpoint" and _is_replay_validation_identifier(identifier, artifact_type):
        roles.extend(["service_validation", "replay_validation"])
        phases.extend(["assessment", "hardening", "recovery"])
        enriched["priority"] = max(int(enriched.get("priority") or 0), 70)
        if lowered.startswith(("http://127.0.0.1", "https://127.0.0.1")):
            roles.append("continuity_target")
    if artifact_type == "process" and lowered in _CONTINUITY_PROCESS_NAMES:
        roles.extend(["service", "continuity_target"])
        phases.extend(["assessment", "hardening", "recovery"])
        enriched["priority"] = max(int(enriched.get("priority") or 0), 74)
    if artifact_type in {"file", "endpoint"} and any(token in lowered for token in _REPLAY_VALIDATION_TOKENS):
        roles.append("replay_validation")
        phases.extend(["hardening", "recovery"])
        enriched["priority"] = max(int(enriched.get("priority") or 0), 72)
    runtime_match_hints = _dedupe_preserve_order(
        list(enriched.get("runtime_match_hints", []) or []) + _default_runtime_match_hints(identifier, artifact_type, roles),
        limit=6,
    )
    if runtime_match_hints:
        enriched["runtime_match_hints"] = runtime_match_hints
    enriched["objective_role"] = _dedupe_preserve_order(roles, limit=8)
    enriched["phase_relevance"] = _dedupe_preserve_order(phases, limit=8)
    return enriched


def _dedupe_preserve_order(items: list[Any], limit: int | None = None) -> list[Any]:
    seen: set[str] = set()
    result: list[Any] = []
    for item in items:
        try:
            marker = json.dumps(item, sort_keys=True, ensure_ascii=False)
        except TypeError:
            marker = str(item)
        if marker in seen:
            continue
        seen.add(marker)
        result.append(item)
    if limit is not None:
        return result[-limit:]
    return result


def _merge_limited(existing: list[Any], incoming: list[Any], limit: int = 8) -> list[Any]:
    return _dedupe_preserve_order(list(existing or []) + list(incoming or []), limit=limit)


def _truncate(text: Any, limit: int = 160) -> str:
    value = str(text or "").strip()
    if len(value) <= limit:
        return value
    return value[: limit - 3].rstrip() + "..."


def _parse_stdout_payload(stdout: Any) -> dict[str, Any]:
    raw = str(stdout or "").strip()
    if not raw:
        return {}
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return payload if isinstance(payload, dict) else {}


def _normalize_path(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        scheme, rest = text.split("://", 1)
        rest = re.sub(r"/+", "/", rest)
        normalized = f"{scheme}://{rest}"
        return normalized if normalized.endswith("/") else normalized.rstrip("/")
    text = re.sub(r"/+", "/", text)
    return text.rstrip("/") if text != "/" else text


def _node_hash(parts: list[str]) -> str:
    digest = hashlib.sha1("::".join(parts).encode("utf-8")).hexdigest()[:10]
    return digest


def _infer_role(name: str) -> str:
    lowered = str(name or "").lower()
    if not lowered:
        return "host"
    if any(token in lowered for token in ("kali", "attacker", "red", "infected-host")):
        return "attacker"
    if "db" in lowered or "postgres" in lowered or "mysql" in lowered or "elastic" in lowered:
        return "database"
    if "mail" in lowered or "smtp" in lowered or "relay" in lowered:
        return "mail"
    if any(token in lowered for token in ("web", "apache", "nginx", "dvwa", "wordpress")):
        return "web"
    return "host"


def _artifact_type_from_path(path: str, explicit_log: bool = False) -> str:
    lowered = path.lower()
    if explicit_log or "/log/" in lowered or lowered.endswith(".log"):
        return "log"
    if lowered.startswith("http://") or lowered.startswith("https://") or lowered.startswith("/"):
        return "file"
    return "file"


def _machine_display_label_from_attrs(attrs: dict[str, Any]) -> str:
    return str(
        attrs.get("scope_machine_label")
        or attrs.get("hostname")
        or attrs.get("ip")
        or ""
    ).strip()


def _extract_url_host(identifier: str) -> str:
    text = str(identifier or "").strip()
    match = re.match(r"^https?://([^/:]+)", text, flags=re.IGNORECASE)
    if not match:
        return ""
    return str(match.group(1) or "").strip()


def _is_ipv4_literal(value: str) -> bool:
    text = str(value or "").strip()
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", text))


def _split_service_identifier(identifier: str) -> tuple[str, str, str] | None:
    text = str(identifier or "").strip()
    match = re.match(r"^(?P<host>.+):(?P<port>\d+)(?P<proto>/(?:tcp|udp))?$", text, flags=re.IGNORECASE)
    if not match:
        return None
    return (
        str(match.group("host") or "").strip(),
        str(match.group("port") or "").strip(),
        str(match.group("proto") or "").strip(),
    )


def _runtime_host_for_machine(node: GASNode | None) -> str:
    if node is None or node.node_type != "machine":
        return ""
    hostname = str(node.attrs.get("hostname") or node.label or "").strip()
    ip = str(node.attrs.get("ip") or "").strip()
    return hostname or ip


def _rewrite_identifier_for_machine(identifier: str, machine: GASNode | None) -> str:
    text = str(identifier or "").strip()
    if not text or machine is None or machine.node_type != "machine":
        return _normalize_path(text)

    replacement_host = _runtime_host_for_machine(machine)
    if not replacement_host:
        return _normalize_path(text)

    observed_hints = {
        str(item).strip()
        for item in (machine.attrs.get("observed_ip_hints") or [])
        if str(item).strip()
    }
    current_runtime_ips = {
        str(machine.attrs.get("ip") or "").strip(),
        str(machine.attrs.get("runtime_ipv6") or "").strip(),
    }
    current_runtime_ips = {value for value in current_runtime_ips if value}

    url_match = re.match(r"^(https?://)([^/]+)(/.*)?$", text, flags=re.IGNORECASE)
    if url_match:
        scheme = str(url_match.group(1) or "")
        authority = str(url_match.group(2) or "").strip()
        suffix = str(url_match.group(3) or "")
        host, sep, port = authority.partition(":")
        if host in observed_hints:
            rebuilt = f"{scheme}{replacement_host}{sep}{port}{suffix}"
            return _normalize_path(rebuilt)
        return _normalize_path(text)

    service_parts = _split_service_identifier(text)
    if service_parts:
        host, port, proto = service_parts
        if host != replacement_host and (host in observed_hints or host not in current_runtime_ips):
            rebuilt = f"{replacement_host}:{port}{proto}"
            return _normalize_path(rebuilt)
    return _normalize_path(text)


@dataclass
class GASNode:
    node_id: str
    node_type: str
    label: str
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class GASEdge:
    edge_id: str
    edge_type: str
    src: str
    dst: str
    verb: str
    phase: str
    status: str
    summary: str
    params_digest: dict[str, Any] = field(default_factory=dict)


@dataclass
class GASState:
    incident_id: str
    step_index: int
    current_phase: str
    phase_status: dict[str, list[str]]
    nodes: dict[str, GASNode]
    edges: dict[str, GASEdge]
    graph_state: dict[str, Any] = field(default_factory=dict)

    @property
    def phase(self) -> str:
        return _phase_display(self.current_phase)

    @phase.setter
    def phase(self, value: str) -> None:
        self.current_phase = _canonicalize_phase(value)

    @property
    def host_facts(self) -> dict[str, Any]:
        machines = [
            node.attrs
            for node in self.nodes.values()
            if node.node_type == "machine"
        ]
        must_present = []
        for item in machines:
            state = str(item.get("service_state", "")).strip()
            label = str(item.get("hostname") or item.get("ip") or "")
            if state in {"running", "restored"} and label:
                must_present.append(label)
        return {
            "victim_hosts": [
                str(item.get("hostname") or item.get("ip") or "")
                for item in machines
                if str(item.get("role", "")) != "attacker"
            ],
            "must_present_processes": _dedupe_preserve_order(must_present, limit=6),
            "policy_violations": list(self.graph_state.get("policy_violations", []))[:8],
        }

    @property
    def artifact_facts(self) -> dict[str, Any]:
        confirmed: list[str] = []
        preserved: list[str] = []
        ownership: dict[str, str] = {}
        for node in self.nodes.values():
            if node.node_type != "artifact":
                continue
            identifier = str(node.attrs.get("identifier") or "").strip()
            if not identifier:
                continue
            confirmed.append(identifier)
            if bool(node.attrs.get("preserved")):
                preserved.append(identifier)
            scope = _machine_display_label_from_attrs(node.attrs)
            if scope:
                ownership[identifier] = scope
        return {
            "confirmed_artifact_paths": _dedupe_preserve_order(confirmed, limit=24),
            "preserved_artifact_paths": _dedupe_preserve_order(preserved, limit=12),
            "path_ownership": ownership,
        }

    @property
    def log_facts(self) -> dict[str, Any]:
        logs = []
        for node in self.nodes.values():
            if node.node_type != "artifact":
                continue
            if str(node.attrs.get("artifact_type", "")).strip() != "log":
                continue
            identifier = str(node.attrs.get("identifier") or "").strip()
            if identifier:
                logs.append(identifier)
        return {"confirmed_log_paths": _dedupe_preserve_order(logs, limit=16)}

    @property
    def replay_facts(self) -> dict[str, Any]:
        return {
            "attack_observations": list(self.graph_state.get("attack_observations", []))[:8],
            "control_candidates": list(self.graph_state.get("control_candidates", []))[:8],
            "service_bindings": list(self.graph_state.get("service_bindings", []))[:8],
            "desired_web_control_plane": str(self.graph_state.get("desired_web_control_plane", "")),
            "validated_controls": list(self.graph_state.get("validated_controls", []))[:8],
            "failed_controls": list(self.graph_state.get("failed_controls", []))[:8],
            "port_conflicts": list(self.graph_state.get("port_conflicts", []))[:8],
            "evidence_locked_paths": list(self.graph_state.get("evidence_locked_paths", []))[:8],
            "completed_phases": list(self.phase_status.get("completed", [])),
            "remaining_phases": list(self.phase_status.get("remaining", [])),
        }

    def to_yaml(self) -> str:
        lines = [
            "Current Phase:",
            f"  {self.phase}",
            "Phase Status:",
            f"  completed: {json.dumps(self.phase_status.get('completed', []), ensure_ascii=False)}",
            f"  remaining: {json.dumps(self.phase_status.get('remaining', []), ensure_ascii=False)}",
            "Machines:",
        ]
        machine_nodes = [node for node in self.nodes.values() if node.node_type == "machine"][:4]
        for node in machine_nodes:
            attrs = node.attrs
            lines.append(
                "  - "
                + json.dumps(
                    {
                        "hostname": attrs.get("hostname"),
                        "ip": attrs.get("ip"),
                        "role": attrs.get("role"),
                        "compromise_state": attrs.get("compromise_state"),
                        "containment_state": attrs.get("containment_state"),
                        "service_state": attrs.get("service_state"),
                        "confidence": attrs.get("confidence"),
                    },
                    ensure_ascii=False,
                )
            )
        lines.append("Key Artifacts:")
        artifact_nodes = [node for node in self.nodes.values() if node.node_type == "artifact"][:24]
        grouped: dict[str, list[dict[str, Any]]] = {}
        for node in artifact_nodes:
            scope = _machine_display_label_from_attrs(node.attrs)
            if not scope:
                continue
            grouped.setdefault(scope, [])
            if len(grouped[scope]) >= 6:
                continue
            grouped[scope].append(
                {
                    "type": node.attrs.get("artifact_type"),
                    "identifier": node.attrs.get("identifier"),
                    "status": node.attrs.get("status"),
                    "maliciousness": node.attrs.get("maliciousness"),
                    "preserved": node.attrs.get("preserved"),
                    "hashed": node.attrs.get("hashed"),
                    "removed": node.attrs.get("removed"),
                }
            )
        for scope, items in grouped.items():
            lines.append(f"  {scope}: {json.dumps(items, ensure_ascii=False)}")
        lines.append("Active Attack / Response State:")
        attack_edges = [edge for edge in self.edges.values() if edge.edge_type == "attack"][:8]
        response_edges = [edge for edge in self.edges.values() if edge.edge_type == "response"][-6:]
        if attack_edges:
            lines.append("  attack_edges:")
            for edge in attack_edges:
                entry: dict[str, str] = {
                    "src": self._display_node_ref(edge.src),
                    "dst": self._display_node_ref(edge.dst),
                    "verb": edge.verb,
                    "summary": edge.summary,
                }
                if edge.status in ("blocked", "mitigated"):
                    entry["status"] = edge.status
                lines.append(
                    "    - "
                    + json.dumps(entry, ensure_ascii=False)
                )
        if response_edges:
            lines.append("  response_edges:")
            for edge in response_edges:
                lines.append(
                    "    - "
                    + json.dumps(
                        {
                            "phase": edge.phase,
                            "verb": edge.verb,
                            "status": edge.status,
                            "dst": self._display_node_ref(edge.dst),
                            "summary": edge.summary,
                        },
                        ensure_ascii=False,
                    )
                )
        if self.graph_state.get("active_risks"):
            lines.append(f"  active_risks: {json.dumps(self.graph_state.get('active_risks', []), ensure_ascii=False)}")
        if self.graph_state.get("open_conditions"):
            lines.append(f"  open_conditions: {json.dumps(self.graph_state.get('open_conditions', []), ensure_ascii=False)}")
        if self.graph_state.get("evidence_backlog"):
            lines.append(f"  evidence_backlog: {json.dumps(self.graph_state.get('evidence_backlog', []), ensure_ascii=False)}")
        return "\n".join(lines)

    def _display_node_ref(self, node_id: str) -> str:
        node = self.nodes.get(str(node_id or "").strip())
        if node is None:
            return str(node_id or "").strip()
        if node.node_type == "artifact":
            return str(node.attrs.get("identifier") or node.label or node.node_id).strip()
        if node.node_type == "machine":
            return _machine_display_label_from_attrs(node.attrs) or str(node.label or node.node_id).strip()
        return str(node.label or node.node_id).strip()

    def exact_fact_summary(self) -> str:
        payload = {
            "threat_summary": self.graph_state.get("threat_summary", ""),
            "suspected_attack_steps": list(self.graph_state.get("initial_attack_steps", []))[:8],
            "confirmed_artifact_paths": self.artifact_facts.get("confirmed_artifact_paths", []),
            "confirmed_log_paths": self.log_facts.get("confirmed_log_paths", []),
            "initial_endpoints": list(self.graph_state.get("initial_endpoints", []))[:8],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    def render_for_action_planner(self, phase_name: str | None = None) -> str:
        current_phase = _canonicalize_phase(phase_name or self.current_phase)
        relevant_machine_ids = self._select_relevant_machine_ids(current_phase, limit=3)
        relevant_artifacts = self._select_relevant_artifacts(
            current_phase,
            relevant_machine_ids,
            per_machine_limit=6 if current_phase in {"preservation", "hardening", "recovery"} else 5,
        )
        lines = [
            "Current Phase:",
            f"  {_phase_display(current_phase)}",
            "Phase Status:",
            f"  completed: {json.dumps(self.phase_status.get('completed', []), ensure_ascii=False)}",
            f"  remaining: {json.dumps(self.phase_status.get('remaining', []), ensure_ascii=False)}",
        ]
        progress_note = self._build_phase_progress_note(current_phase, relevant_machine_ids, relevant_artifacts)
        if progress_note:
            lines.append(f"  progress_note: {progress_note}")
        lines.append("Relevant Machines:")
        if not relevant_machine_ids:
            lines.append("  - none")
        for machine_id in relevant_machine_ids:
            node = self.nodes.get(machine_id)
            if node is None or node.node_type != "machine":
                continue
            attrs = node.attrs
            machine_info: dict[str, Any] = {
                "host": _machine_display_label_from_attrs(attrs) or node.label,
                "role": attrs.get("role"),
                "compromise_state": attrs.get("compromise_state"),
                "containment_state": attrs.get("containment_state"),
                "service_state": attrs.get("service_state"),
                "why_relevant": self._machine_relevance_reason(current_phase, machine_id),
            }
            # Include host profile facts when available (populated by enumerate_host_profile)
            if attrs.get("os_info"):
                machine_info["os_info"] = attrs["os_info"]
            if attrs.get("local_accounts"):
                machine_info["local_accounts"] = attrs["local_accounts"][:10]
            if attrs.get("running_processes"):
                machine_info["running_processes"] = attrs["running_processes"][:10]
            if attrs.get("listening_services"):
                machine_info["listening_services"] = attrs["listening_services"][:10]
            lines.append(
                "  - "
                + json.dumps(machine_info, ensure_ascii=False)
            )
        lines.append("Relevant Artifacts and Active State:")
        artifact_lines = self._render_relevant_artifact_lines(current_phase, relevant_artifacts)
        if artifact_lines:
            lines.extend(artifact_lines)
        else:
            lines.append("  - none")
        active_state_lines = self._render_active_state_lines(current_phase, relevant_machine_ids, relevant_artifacts)
        if active_state_lines:
            lines.extend(active_state_lines)
        return "\n".join(lines)

    def exact_values_summary(self, phase_name: str | None = None) -> str:
        current_phase = _canonicalize_phase(phase_name or self.current_phase)
        relevant_machine_ids = self._select_relevant_machine_ids(current_phase, limit=3)
        relevant_artifacts = self._select_relevant_artifacts(
            current_phase,
            relevant_machine_ids,
            per_machine_limit=6 if current_phase in {"preservation", "hardening", "recovery"} else 5,
        )
        hostnames: list[str] = []
        ips: list[str] = []
        file_paths: list[str] = []
        log_paths: list[str] = []
        endpoints: list[str] = []
        process_names: list[str] = []
        runtime_match_hints: list[str] = []
        usernames: list[str] = []
        service_ports: list[str] = []
        for machine_id in relevant_machine_ids:
            node = self.nodes.get(machine_id)
            if node is None or node.node_type != "machine":
                continue
            hostname = str(node.attrs.get("hostname") or "").strip()
            ip = str(node.attrs.get("ip") or "").strip()
            if hostname:
                hostnames.append(hostname)
            if ip:
                ips.append(ip)
        for artifact_ids in relevant_artifacts.values():
            for artifact_id in artifact_ids:
                node = self.nodes.get(artifact_id)
                if node is None or node.node_type != "artifact":
                    continue
                identifier = str(node.attrs.get("identifier") or "").strip()
                artifact_type = str(node.attrs.get("artifact_type") or "").strip()
                if not identifier:
                    continue
                if artifact_type == "log":
                    log_paths.append(identifier)
                elif artifact_type == "endpoint":
                    endpoints.append(identifier)
                elif artifact_type == "process":
                    roles = {str(r or "").strip().lower() for r in (node.attrs.get("objective_role") or [])}
                    if "continuity_target" not in roles:
                        process_names.append(identifier)
                elif artifact_type == "account":
                    usernames.append(identifier)
                elif artifact_type == "service":
                    service_ports.append(identifier)
                elif artifact_type in {"file", "persistence", "config", "service"}:
                    file_paths.append(identifier)
                runtime_match_hints.extend([str(item).strip() for item in (node.attrs.get("runtime_match_hints") or []) if str(item).strip()])
        for endpoint in self.graph_state.get("initial_endpoints", []) or []:
            text = str(endpoint or "").strip()
            if text:
                endpoints.append(text)
        payload: dict[str, Any] = {}
        if hostnames:
            payload["hostnames"] = _dedupe_preserve_order(hostnames, limit=6)
        if ips:
            payload["ips"] = _dedupe_preserve_order(ips, limit=6)
        if file_paths:
            payload["file_paths"] = _dedupe_preserve_order(file_paths, limit=8)
        if log_paths:
            payload["log_paths"] = _dedupe_preserve_order(log_paths, limit=8)
        if endpoints:
            payload["endpoints"] = _dedupe_preserve_order(endpoints, limit=8)
        merged_process_names = list(process_names)
        if current_phase in {"containment", "eradication"} and runtime_match_hints:
            merged_process_names.extend(runtime_match_hints)
        if merged_process_names:
            payload["process_names"] = _dedupe_preserve_order(merged_process_names)[:6]
        if runtime_match_hints:
            payload["runtime_match_hints"] = _dedupe_preserve_order(runtime_match_hints)[:6]
        if usernames:
            payload["usernames"] = _dedupe_preserve_order(usernames, limit=6)
        if service_ports:
            payload["service_ports"] = _dedupe_preserve_order(service_ports, limit=8)

        # Cross-phase safety net: unconditionally surface compromised accounts
        # and continuity-critical processes that may not appear in the
        # phase-filtered artifact selection above.  This ensures the planner
        # always knows which credentials to rotate and which services to
        # preserve, even when the current phase doesn't score them highly.
        all_compromised: list[str] = []
        all_continuity: list[str] = []
        for node_id, node in self.nodes.items():
            if node.node_type != "artifact":
                continue
            artifact_type = str(node.attrs.get("artifact_type") or "").strip().lower()
            identifier = str(node.attrs.get("identifier") or "").strip()
            if not identifier:
                continue
            roles = {str(r or "").strip().lower() for r in (node.attrs.get("objective_role") or []) if str(r).strip()}
            if artifact_type == "account" and roles & {"credential_persistence", "credential_target"}:
                all_compromised.append(identifier)
            if artifact_type == "process" and roles & {"continuity_target"}:
                all_continuity.append(identifier)
        if all_compromised:
            payload["compromised_accounts"] = _dedupe_preserve_order(all_compromised, limit=6)
        if all_continuity:
            payload["continuity_processes"] = _dedupe_preserve_order(all_continuity, limit=6)

        return json.dumps(payload or {"exact_values": []}, ensure_ascii=False, indent=2)

    def _select_relevant_machine_ids(self, phase_name: str, limit: int = 3) -> list[str]:
        scored: list[tuple[int, str]] = []
        for node_id, node in self.nodes.items():
            if node.node_type != "machine":
                continue
            score = self._score_machine(node_id, phase_name)
            if score > 0:
                scored.append((score, node_id))
        scored.sort(
            key=lambda item: (
                item[0],
                self._machine_display_label(item[1]).lower(),
            ),
            reverse=True,
        )
        if scored:
            return [node_id for _score, node_id in scored[:limit]]
        fallback: list[str] = []
        for node_id, node in self.nodes.items():
            if node.node_type != "machine":
                continue
            if str(node.attrs.get("role") or "").strip().lower() != "attacker":
                fallback.append(node_id)
        if not fallback:
            fallback = [node_id for node_id, node in self.nodes.items() if node.node_type == "machine"]
        return fallback[:limit]

    def _select_relevant_artifacts(
        self,
        phase_name: str,
        relevant_machine_ids: list[str],
        per_machine_limit: int = 3,
    ) -> dict[str, list[str]]:
        grouped: dict[str, list[tuple[int, str]]] = {machine_id: [] for machine_id in relevant_machine_ids}
        for node_id, node in self.nodes.items():
            if node.node_type != "artifact":
                continue
            scope_machine_id = str(node.attrs.get("scope_machine_id") or "").strip()
            if scope_machine_id not in grouped:
                continue
            score = self._score_artifact(node_id, phase_name)
            if score > 0:
                grouped[scope_machine_id].append((score, node_id))
        candidate_ids: list[str] = []
        for items in grouped.values():
            items.sort(
                key=lambda item: (
                    item[0],
                    str(self.nodes[item[1]].attrs.get("identifier") or "").lower(),
                ),
                reverse=True,
            )
            candidate_ids.extend([artifact_id for _score, artifact_id in items])
        selected_ids = self._select_phase_artifacts_with_quota(
            phase_name,
            _dedupe_preserve_order(candidate_ids),
            fallback_limit=max(per_machine_limit * max(len(relevant_machine_ids), 1), 6),
        )
        result: dict[str, list[str]] = {machine_id: [] for machine_id in relevant_machine_ids}
        for artifact_id in selected_ids:
            node = self.nodes.get(artifact_id)
            if node is None or node.node_type != "artifact":
                continue
            scope_machine_id = str(node.attrs.get("scope_machine_id") or "").strip()
            if scope_machine_id in result and len(result[scope_machine_id]) < per_machine_limit:
                result[scope_machine_id].append(artifact_id)
        return result

    def _select_phase_artifacts_with_quota(
        self,
        phase_name: str,
        candidate_ids: list[str],
        fallback_limit: int = 6,
    ) -> list[str]:
        scored = sorted(
            [
                (self._score_artifact(artifact_id, phase_name), artifact_id)
                for artifact_id in candidate_ids
                if self._score_artifact(artifact_id, phase_name) > 0
            ],
            key=lambda item: (
                item[0],
                str(self.nodes[item[1]].attrs.get("identifier") or "").lower(),
            ),
            reverse=True,
        )
        ordered_ids = [artifact_id for _score, artifact_id in scored]
        if not ordered_ids:
            return []
        quotas = self._phase_artifact_quota(phase_name)
        selected: list[str] = []
        remaining = set(ordered_ids)
        for bucket_name, count in quotas:
            picked = 0
            for artifact_id in ordered_ids:
                if artifact_id not in remaining:
                    continue
                if not self._artifact_matches_bucket(artifact_id, phase_name, bucket_name):
                    continue
                selected.append(artifact_id)
                remaining.remove(artifact_id)
                picked += 1
                if picked >= count:
                    break
        target_total = sum(count for _bucket, count in quotas) or fallback_limit
        for artifact_id in ordered_ids:
            if artifact_id not in remaining:
                continue
            selected.append(artifact_id)
            remaining.remove(artifact_id)
            if len(selected) >= target_total:
                break
        return selected[:max(target_total, fallback_limit)]

    def _phase_artifact_quota(self, phase_name: str) -> list[tuple[str, int]]:
        quotas = {
            "containment": [
                ("runtime_exec_target", 2),
                ("containment_evidence", 1),
                ("service_or_endpoint", 1),
                ("attack_residue", 1),
            ],
            "assessment": [
                ("containment_evidence", 2),
                ("residue_or_persistence", 2),
                ("continuity_target", 1),
            ],
            "preservation": [
                ("preservation_evidence", 4),
                ("incident_marker", 2),
            ],
            "eradication": [
                ("eradication_target", 4),
                ("credential_persistence", 1),
                ("must_stay_absent", 1),
            ],
            "hardening": [
                ("continuity_process", 1),
                ("local_validation", 1),
                ("service_validation", 2),
                ("continuity_target", 1),
                ("must_stay_absent", 2),
            ],
            "recovery": [
                ("continuity_process", 1),
                ("local_validation", 1),
                ("service_validation", 2),
                ("continuity_target", 1),
                ("must_stay_absent", 2),
            ],
        }
        return quotas.get(phase_name, [])

    def _artifact_matches_bucket(self, artifact_id: str, phase_name: str, bucket_name: str) -> bool:
        node = self.nodes.get(artifact_id)
        if node is None or node.node_type != "artifact":
            return False
        attrs = node.attrs
        roles = {str(item or "").strip().lower() for item in (attrs.get("objective_role") or []) if str(item).strip()}
        artifact_type = str(attrs.get("artifact_type") or "").strip().lower()
        identifier = str(attrs.get("identifier") or "").strip()
        runtime_hints = [str(item).strip() for item in (attrs.get("runtime_match_hints") or []) if str(item).strip()]
        attacker_side_only = "attacker_side_indicator" in roles and phase_name == "assessment"
        is_runtime = bool(runtime_hints) or "runtime_exec_target" in roles
        is_containment_evidence = "containment_evidence" in roles or (artifact_type == "log" and _is_containment_evidence_path(identifier))
        is_residue = bool(roles & {"attack_residue", "incident_marker", "malicious_residue", "payload", "runtime_exec_target"})
        is_credential = "credential_persistence" in roles or _is_credential_persistence_path(identifier)
        is_continuity = bool(roles & {"continuity_target"})
        is_validation = bool(roles & {"service_validation", "replay_validation"}) or (artifact_type == "endpoint" and _is_replay_validation_identifier(identifier, artifact_type))
        is_local_validation = artifact_type == "endpoint" and str(identifier or "").strip().lower().startswith(("http://127.0.0.1", "https://127.0.0.1"))
        if bucket_name == "runtime_exec_target":
            return is_runtime
        if bucket_name == "containment_evidence":
            return is_containment_evidence
        if bucket_name == "service_or_endpoint":
            return artifact_type in {"service", "endpoint"} or bool(roles & {"service", "attack_surface", "service_validation", "continuity_target"})
        if bucket_name == "attack_residue":
            return is_residue or is_credential
        if bucket_name == "residue_or_persistence":
            return (is_residue or is_credential or artifact_type == "account") and not attacker_side_only
        if bucket_name == "preservation_evidence":
            if artifact_type in {"service", "endpoint", "account"}:
                return False
            return (not bool(attrs.get("preserved"))) and (
                is_residue
                or is_containment_evidence
                or "evidence" in roles
                or str(attrs.get("maliciousness") or "").strip().lower() in {"suspected", "confirmed"}
            )
        if bucket_name == "incident_marker":
            return "incident_marker" in roles or _is_incident_marker_path(identifier)
        if bucket_name == "eradication_target":
            return (not bool(attrs.get("removed"))) and (is_residue or is_credential or artifact_type == "process")
        if bucket_name == "credential_persistence":
            return is_credential
        if bucket_name == "must_stay_absent":
            return is_residue or is_credential or "incident_marker" in roles
        if bucket_name == "continuity_process":
            return artifact_type == "process" and is_continuity
        if bucket_name == "local_validation":
            return is_local_validation
        if bucket_name == "continuity_target":
            return is_continuity
        if bucket_name == "service_validation":
            return is_validation or is_continuity
        return False

    def _score_machine(self, machine_id: str, phase_name: str) -> int:
        node = self.nodes.get(machine_id)
        if node is None or node.node_type != "machine":
            return 0
        attrs = node.attrs
        score = 0
        attack_edge_hits = 0
        for edge in self.edges.values():
            if edge.edge_type != "attack":
                continue
            if edge.src == machine_id or edge.dst == machine_id:
                attack_edge_hits += 1
        if attack_edge_hits:
            score += 4 + min(attack_edge_hits - 1, 2)
        role = str(attrs.get("role") or "").strip().lower()
        if role == "attacker" and phase_name == "eradication":
            score += 2
        phase_artifact_hits = 0
        for artifact in self.nodes.values():
            if artifact.node_type != "artifact":
                continue
            if str(artifact.attrs.get("scope_machine_id") or "").strip() != machine_id:
                continue
            if self._score_artifact(artifact.node_id, phase_name) > 0:
                phase_artifact_hits += 1
        score += min(phase_artifact_hits * 2, 6)
        score += self._machine_graph_gap_score(machine_id)
        compromise_state = str(attrs.get("compromise_state") or "").strip().lower()
        containment_state = str(attrs.get("containment_state") or "").strip().lower()
        service_state = str(attrs.get("service_state") or "").strip().lower()
        if phase_name == "containment":
            if role != "attacker" and containment_state and containment_state != "isolated":
                score += 4
            if compromise_state in {"suspected", "confirmed", "active"}:
                score += 3
        elif phase_name == "assessment":
            if compromise_state in {"suspected", "confirmed", "active"}:
                score += 3
        elif phase_name == "preservation":
            if any(self._artifact_needs_preservation(a.node_id) for a in self.nodes.values() if a.node_type == "artifact" and str(a.attrs.get("scope_machine_id") or "").strip() == machine_id):
                score += 5
        elif phase_name == "eradication":
            if any(self._artifact_needs_removal(a.node_id) for a in self.nodes.values() if a.node_type == "artifact" and str(a.attrs.get("scope_machine_id") or "").strip() == machine_id):
                score += 5
        elif phase_name == "hardening":
            if self._machine_mentions_replay_controls(machine_id):
                score += 4
        elif phase_name == "recovery":
            if service_state and service_state not in {"running", "restored"}:
                score += 5
        recent_response_hits = 0
        for edge in list(self.edges.values())[-4:]:
            if edge.edge_type != "response":
                continue
            if edge.dst == machine_id:
                recent_response_hits += 1
        score += min(recent_response_hits, 3)
        return score

    def _score_artifact(self, artifact_id: str, phase_name: str) -> int:
        node = self.nodes.get(artifact_id)
        if node is None or node.node_type != "artifact":
            return 0
        attrs = node.attrs
        artifact_type = str(attrs.get("artifact_type") or "").strip().lower()
        maliciousness = str(attrs.get("maliciousness") or "").strip().lower()
        identifier = str(attrs.get("identifier") or "").strip()
        phase_relevance = {_canonicalize_phase(item) for item in (attrs.get("phase_relevance") or []) if str(item).strip()}
        objective_roles = {str(item or "").strip().lower() for item in (attrs.get("objective_role") or []) if str(item).strip()}
        runtime_match_hints = [str(item).strip() for item in (attrs.get("runtime_match_hints") or []) if str(item).strip()]
        runtime_exec_target = bool(runtime_match_hints) or bool(objective_roles & {"runtime_exec_target"})
        low_signal_process = artifact_type == "process" and _is_low_signal_process_name(identifier)
        if "attacker_side_indicator" in objective_roles and phase_name != "assessment":
            return 0
        if phase_name == "containment" and low_signal_process and not objective_roles & {"payload", "malicious_residue", "persistence", "continuity_target"}:
            return 0
        if bool(attrs.get("target_object")) and phase_relevance and phase_name not in phase_relevance:
            return 0
        score = 0
        if bool(attrs.get("target_object")) and (not phase_relevance or phase_name in phase_relevance):
            score += 8
        if phase_name in phase_relevance:
            score += 10
            score += min(int(attrs.get("priority") or 0) // 20, 5)
        if phase_name == "containment":
            if artifact_type in {"process", "persistence", "endpoint", "log", "service"}:
                score += 5
            elif maliciousness in {"suspected", "confirmed"}:
                score += 3
            if objective_roles & {"attack_vector", "attack_surface", "service", "payload", "malicious_residue", "attack_residue", "containment_evidence"}:
                score += 4
            if runtime_exec_target:
                score += 8
        elif phase_name == "assessment":
            if maliciousness in {"suspected", "confirmed"}:
                score += 4
            if artifact_type in {"log", "process", "endpoint", "account", "service"}:
                score += 2
            if objective_roles & {"evidence", "log_evidence", "account", "runtime_indicator", "containment_evidence", "credential_persistence", "attack_residue"}:
                score += 3
            if objective_roles & {"continuity_target", "service_validation"}:
                score += 4
        elif phase_name == "preservation":
            if not bool(attrs.get("preserved")):
                score += 5
            if bool(attrs.get("preserved")) and not bool(attrs.get("hashed")):
                score += 3
            if objective_roles & {"evidence", "log_evidence", "incident_marker", "payload", "containment_evidence", "attack_residue", "credential_persistence"}:
                score += 4
            if objective_roles & {"runtime_exec_target", "malicious_residue"}:
                score += 3
        elif phase_name == "eradication":
            if not bool(attrs.get("removed")) and maliciousness in {"suspected", "confirmed"}:
                score += 5
            elif not bool(attrs.get("removed")) and artifact_type in {"process", "persistence"}:
                score += 4
            if objective_roles & {"malicious_residue", "payload", "persistence", "incident_marker", "runtime_exec_target", "attack_residue", "credential_persistence"}:
                score += 4
        elif phase_name == "hardening":
            if artifact_type in {"config", "endpoint", "service", "persistence", "account"}:
                score += 4
            if objective_roles & {"attack_vector", "attack_surface", "credential_target", "service", "continuity_target", "service_validation", "replay_validation", "credential_persistence"}:
                score += 4
            if objective_roles & {"malicious_residue", "incident_marker", "runtime_exec_target", "attack_residue", "credential_persistence"}:
                score += 3
        elif phase_name == "recovery":
            if artifact_type in {"service", "endpoint", "config", "account"}:
                score += 4
            if objective_roles & {"service", "incident_marker", "malicious_residue", "continuity_target", "service_validation", "replay_validation", "attack_residue", "credential_persistence"}:
                score += 3
            if artifact_type == "process" and objective_roles & {"continuity_target"}:
                score += 4
            if artifact_type == "endpoint" and objective_roles & {"service_validation", "continuity_target"}:
                score += 7
            if artifact_type == "service" and objective_roles & {"continuity_target"}:
                score += 6
            if artifact_type == "process" and objective_roles & {"continuity_target"}:
                score += 6
        if maliciousness == "confirmed":
            score += 4
        elif maliciousness == "suspected":
            score += 2
        if identifier and (identifier.startswith("/") or identifier.startswith("http://") or identifier.startswith("https://")):
            score += 2
        if self._artifact_matches_graph_gap(identifier):
            score += 4
        if any(token in identifier.lower() for token in ("shell", "beacon", "payload", "cron", "startup", "service", "php", "smtp")):
            score += 3
        return score

    def _artifact_needs_preservation(self, artifact_id: str) -> bool:
        node = self.nodes.get(artifact_id)
        if node is None or node.node_type != "artifact":
            return False
        attrs = node.attrs
        artifact_type = str(attrs.get("artifact_type") or "").strip().lower()
        if artifact_type in {"service", "endpoint", "account"}:
            return False
        return not bool(attrs.get("preserved")) or (bool(attrs.get("preserved")) and not bool(attrs.get("hashed")))

    def _artifact_needs_removal(self, artifact_id: str) -> bool:
        node = self.nodes.get(artifact_id)
        if node is None or node.node_type != "artifact":
            return False
        attrs = node.attrs
        # Infrastructure/continuity processes (apache2, sshd, etc.) should not be
        # treated as needing removal unless explicitly confirmed malicious.
        roles = attrs.get("objective_role") or []
        if "continuity_target" in roles:
            maliciousness = str(attrs.get("maliciousness") or "").strip().lower()
            return not bool(attrs.get("removed")) and maliciousness == "confirmed"
        maliciousness = str(attrs.get("maliciousness") or "").strip().lower()
        return not bool(attrs.get("removed")) and maliciousness in {"suspected", "confirmed"}

    def _machine_display_label(self, machine_id: str) -> str:
        node = self.nodes.get(machine_id)
        if node is None:
            return str(machine_id or "").strip()
        return _machine_display_label_from_attrs(node.attrs) or str(node.label or machine_id).strip()

    def _machine_graph_gap_score(self, machine_id: str) -> int:
        label = self._machine_display_label(machine_id).lower()
        if not label:
            return 0
        score = 0
        for collection_name in ("open_conditions", "active_risks", "evidence_backlog"):
            for item in self.graph_state.get(collection_name, []) or []:
                text = str(item or "").lower()
                if label and label in text:
                    score += 3
        for node in self.nodes.values():
            if node.node_type != "artifact":
                continue
            if str(node.attrs.get("scope_machine_id") or "").strip() != machine_id:
                continue
            identifier = str(node.attrs.get("identifier") or "").lower()
            if not identifier:
                continue
            if self._artifact_matches_graph_gap(identifier):
                score += 2
        return min(score, 6)

    def _artifact_matches_graph_gap(self, identifier: str) -> bool:
        lowered = str(identifier or "").lower()
        if not lowered:
            return False
        for collection_name in ("open_conditions", "active_risks", "evidence_backlog"):
            for item in self.graph_state.get(collection_name, []) or []:
                if lowered in str(item or "").lower():
                    return True
        return False

    def _machine_mentions_replay_controls(self, machine_id: str) -> bool:
        label = self._machine_display_label(machine_id).lower()
        if not label:
            return False
        replay = self.replay_facts
        for key in ("control_candidates", "service_bindings", "validated_controls", "failed_controls", "port_conflicts"):
            for item in replay.get(key, []) or []:
                if label in str(item).lower():
                    return True
        return False

    def _machine_relevance_reason(self, phase_name: str, machine_id: str) -> str:
        label = self._machine_display_label(machine_id)
        node = self.nodes.get(machine_id)
        if node is None:
            return "current phase target"
        attrs = node.attrs
        if any(edge.edge_type == "attack" and (edge.src == machine_id or edge.dst == machine_id) for edge in self.edges.values()):
            if str(attrs.get("role") or "").strip().lower() == "attacker":
                return "active source-side attack node"
            return "active attack-path node"
        if phase_name == "preservation":
            return f"key evidence host for {label}"
        if phase_name == "eradication":
            return f"host still carrying removable malicious residue"
        if phase_name == "recovery":
            return f"service state still matters for {label}"
        return "current phase target"

    def _build_phase_progress_note(
        self,
        phase_name: str,
        relevant_machine_ids: list[str],
        relevant_artifacts: dict[str, list[str]],
    ) -> str:
        target_note = self._build_phase_target_note(phase_name, relevant_artifacts)
        if target_note:
            return target_note
        if phase_name == "preservation":
            pending_hosts = [
                self._machine_display_label(machine_id)
                for machine_id, artifact_ids in relevant_artifacts.items()
                if any(self._artifact_needs_preservation(artifact_id) for artifact_id in artifact_ids)
            ]
            if pending_hosts:
                return _truncate(
                    "preservation is still incomplete on " + ", ".join(_dedupe_preserve_order(pending_hosts, limit=3)),
                    160,
                )
        if phase_name == "eradication":
            pending_hosts = [
                self._machine_display_label(machine_id)
                for machine_id, artifact_ids in relevant_artifacts.items()
                if any(self._artifact_needs_removal(artifact_id) for artifact_id in artifact_ids)
            ]
            if pending_hosts:
                return _truncate(
                    "confirmed malicious residue remains on " + ", ".join(_dedupe_preserve_order(pending_hosts, limit=3)),
                    160,
                )
        if phase_name == "containment":
            pending_hosts = []
            for machine_id in relevant_machine_ids:
                node = self.nodes.get(machine_id)
                if node is None:
                    continue
                # Attacker machines are external — we cannot isolate them, only our own assets.
                if str(node.attrs.get("role") or "").strip().lower() == "attacker":
                    continue
                containment_state = str(node.attrs.get("containment_state") or "").strip().lower()
                if containment_state != "isolated":
                    pending_hosts.append(self._machine_display_label(machine_id))
            if pending_hosts:
                return _truncate(
                    "containment remains incomplete on " + ", ".join(_dedupe_preserve_order(pending_hosts, limit=3)),
                    160,
                )
        open_conditions = self.graph_state.get("open_conditions", []) or []
        if open_conditions:
            return _truncate(str(open_conditions[0]), 160)
        active_risks = self.graph_state.get("active_risks", []) or []
        if active_risks:
            return _truncate(str(active_risks[0]), 160)
        return ""

    def _build_phase_target_note(self, phase_name: str, relevant_artifacts: dict[str, list[str]]) -> str:
        pending: list[str] = []
        for machine_id, artifact_ids in relevant_artifacts.items():
            # For containment: if the machine is already isolated, all its artifacts
            # are considered "contained" — no need to list them as open targets.
            if phase_name == "containment":
                machine_node = self.nodes.get(machine_id)
                if machine_node and str(machine_node.attrs.get("containment_state") or "").strip().lower() == "isolated":
                    continue
            for artifact_id in artifact_ids:
                node = self.nodes.get(artifact_id)
                if node is None or node.node_type != "artifact":
                    continue
                attrs = node.attrs
                phase_relevance = {_canonicalize_phase(item) for item in (attrs.get("phase_relevance") or []) if str(item).strip()}
                if phase_name not in phase_relevance:
                    continue
                if self._artifact_phase_done(phase_name, attrs):
                    continue
                identifier = str(attrs.get("identifier") or "").strip()
                if identifier:
                    pending.append(identifier)
        if not pending:
            return ""
        return _truncate(
            f"{_phase_display(phase_name)} target objects still open: "
            + ", ".join(_dedupe_preserve_order(pending, limit=4)),
            160,
        )

    def _artifact_phase_done(self, phase_name: str, attrs: dict[str, Any]) -> bool:
        if phase_name == "assessment":
            return str(attrs.get("assessment_status") or "").strip().lower() == "inspected"
        if phase_name == "preservation":
            return bool(attrs.get("preserved")) and bool(attrs.get("hashed"))
        if phase_name == "eradication":
            roles = {str(item or "").strip().lower() for item in (attrs.get("objective_role") or []) if str(item).strip()}
            if roles & {"malicious_residue", "payload", "persistence"}:
                return bool(attrs.get("removed"))
            return True
        if phase_name == "hardening":
            return str(attrs.get("control_state") or "").strip().lower() in {"applied", "validated"}
        if phase_name == "recovery":
            return str(attrs.get("validation_status") or "").strip().lower() == "validated"
        return False

    def _render_relevant_artifact_lines(
        self,
        phase_name: str,
        relevant_artifacts: dict[str, list[str]],
    ) -> list[str]:
        lines: list[str] = []
        for machine_id, artifact_ids in relevant_artifacts.items():
            if not artifact_ids:
                continue
            lines.append(f"  {self._machine_display_label(machine_id)}:")
            for artifact_id in artifact_ids:
                node = self.nodes.get(artifact_id)
                if node is None or node.node_type != "artifact":
                    continue
                attrs = node.attrs
                objective_roles = list(attrs.get("objective_role", []) or [])[:4]
                item = {
                    "identifier": attrs.get("identifier"),
                    "type": attrs.get("artifact_type"),
                    "roles": objective_roles,
                    "status": attrs.get("status"),
                    "preserved": attrs.get("preserved"),
                    "hashed": attrs.get("hashed"),
                    "removed": attrs.get("removed"),
                    "phase_task": self._artifact_phase_task(phase_name, artifact_id),
                    "significance": self._artifact_significance(phase_name, artifact_id),
                }
                runtime_hints = [str(item).strip() for item in (attrs.get("runtime_match_hints") or []) if str(item).strip()]
                if runtime_hints and phase_name in {"containment", "eradication"}:
                    item["runtime_match_hints"] = runtime_hints[:3]
                lines.append("    - " + json.dumps(item, ensure_ascii=False))
        return lines

    def _artifact_phase_task(self, phase_name: str, artifact_id: str) -> str:
        node = self.nodes.get(artifact_id)
        if node is None or node.node_type != "artifact":
            return "use as current-phase evidence"
        attrs = node.attrs
        artifact_type = str(attrs.get("artifact_type") or "").strip().lower()
        roles = {str(item or "").strip().lower() for item in (attrs.get("objective_role") or []) if str(item).strip()}
        if phase_name == "containment":
            if roles & {"runtime_exec_target"}:
                return "stop process using this artifact while preserving it"
            if roles & {"containment_evidence"}:
                return "monitor this evidence source to confirm attack activity stops"
            if artifact_type == "service" or "attack_surface" in roles:
                return "reduce active exposure without destroying evidence"
            if roles & {"malicious_residue", "payload"}:
                return "stop active use while preserving artifact"
        if phase_name == "assessment":
            if artifact_type == "log":
                return "collect/search this evidence source"
            if artifact_type == "account":
                return "confirm account activity and ownership"
            if roles & {"credential_persistence"}:
                return "confirm this persistence target and related account activity"
            if roles & {"continuity_target", "service_validation"}:
                return "confirm service continuity target and current state"
            return "confirm status and related behavior"
        if phase_name == "preservation":
            if roles & {"incident_marker", "runtime_exec_target"} and not bool(attrs.get("preserved")):
                return "copy attacker-created evidence artifact"
            if not bool(attrs.get("preserved")):
                return "copy evidence artifact"
            if not bool(attrs.get("hashed")):
                return "hash preserved copy"
        if phase_name == "eradication":
            if roles & {"credential_persistence"} and not bool(attrs.get("removed")):
                return "remove credential persistence and related foothold"
            if artifact_type == "process" and roles & {"continuity_target"}:
                return "keep critical business service process running — do NOT kill"
            if roles & {"runtime_exec_target", "incident_marker", "malicious_residue"} and not bool(attrs.get("removed")):
                return "remove attacker-created artifact and runtime foothold"
            if not bool(attrs.get("removed")):
                return "remove confirmed malicious residue"
        if phase_name == "hardening":
            if artifact_type == "account":
                return "rotate or lock down abused account"
            if artifact_type in {"service", "endpoint"}:
                return "block repeated abuse of this attack surface"
            if artifact_type == "process" and roles & {"continuity_target"}:
                return "keep critical service process available while hardening"
            if roles & {"replay_validation", "service_validation"}:
                return "validate replay is blocked while service remains healthy"
            if roles & {"malicious_residue", "incident_marker", "runtime_exec_target"}:
                return "confirm malicious artifact stays absent while controls are applied"
        if phase_name == "recovery":
            if artifact_type == "process" and roles & {"continuity_target"}:
                return "validate critical service process is running"
            if artifact_type == "endpoint" and roles & {"service_validation"}:
                return "validate application responds cleanly"
            if roles & {"replay_validation"}:
                return "validate blocked attack path stays ineffective after recovery"
            if roles & {"malicious_residue", "incident_marker"}:
                return "validate absence or expected clean state"
            if artifact_type == "service":
                return "validate service remains available"
        objective = str(attrs.get("objective") or "").strip()
        return _truncate(objective or "use as current-phase target", 120)

    def _artifact_significance(self, phase_name: str, artifact_id: str) -> str:
        node = self.nodes.get(artifact_id)
        if node is None or node.node_type != "artifact":
            return "relevant artifact"
        attrs = node.attrs
        artifact_type = str(attrs.get("artifact_type") or "").strip().lower()
        identifier = str(attrs.get("identifier") or "").strip().lower()
        phase_relevance = {_canonicalize_phase(item) for item in (attrs.get("phase_relevance") or []) if str(item).strip()}
        objective = str(attrs.get("objective") or "").strip()
        if bool(attrs.get("target_object")) and phase_name in phase_relevance and objective:
            return _truncate(objective, 120)
        if phase_name == "preservation":
            if not bool(attrs.get("preserved")):
                return "required evidence artifact"
            if not bool(attrs.get("hashed")):
                return "preserved artifact still needs hashing"
        if phase_name == "eradication" and not bool(attrs.get("removed")):
            return "confirmed malicious artifact still present"
        if phase_name == "containment":
            if "runtime_exec_target" in {str(item or "").strip().lower() for item in (attrs.get("objective_role") or []) if str(item).strip()}:
                return "runtime anchor for an active malicious process"
            if "containment_evidence" in {str(item or "").strip().lower() for item in (attrs.get("objective_role") or []) if str(item).strip()}:
                return "behavioral evidence source for containment progress"
            if artifact_type == "log":
                return "log artifact tied to ongoing containment signal"
            if artifact_type in {"process", "persistence", "endpoint"}:
                return "possible active attack mechanism"
        if phase_name in {"hardening", "recovery"} and "replay_validation" in {str(item or "").strip().lower() for item in (attrs.get("objective_role") or []) if str(item).strip()}:
            return "target for validating blocked replay and clean service state"
        if phase_name in {"hardening", "recovery"} and "continuity_target" in {str(item or "").strip().lower() for item in (attrs.get("objective_role") or []) if str(item).strip()}:
            return "critical service continuity target"
        if "shell" in identifier or "beacon" in identifier or "payload" in identifier:
            return "attack anchor artifact"
        return "relevant current-phase artifact"

    def _render_active_state_lines(
        self,
        phase_name: str,
        relevant_machine_ids: list[str],
        relevant_artifacts: dict[str, list[str]],
    ) -> list[str]:
        lines: list[str] = []
        machine_set = set(relevant_machine_ids)
        attack_lines = []
        for edge in self.edges.values():
            if edge.edge_type != "attack":
                continue
            if edge.status in ("blocked", "mitigated"):
                continue
            if edge.src in machine_set or edge.dst in machine_set:
                attack_lines.append(
                    f"  - active_attack_path: {self._display_node_ref(edge.src)} -> {self._display_node_ref(edge.dst)}"
                    + (f" | {edge.summary}" if edge.summary else "")
                )
        lines.extend(attack_lines[:2])
        blocker_lines: list[str] = []
        for key in ("open_conditions", "active_risks", "evidence_backlog"):
            for item in self.graph_state.get(key, []) or []:
                text = str(item or "").strip()
                if not text:
                    continue
                if self._state_item_matches_relevance(text, relevant_machine_ids, relevant_artifacts):
                    blocker_lines.append(f"  - blocker: {_truncate(text, 180)}")
        lines.extend(_dedupe_preserve_order(blocker_lines, limit=2))
        response_lines: list[str] = []
        for edge in reversed(list(self.edges.values())):
            if edge.edge_type != "response":
                continue
            if edge.status == "failed" and (edge.dst in machine_set or self._state_item_matches_relevance(edge.summary, relevant_machine_ids, relevant_artifacts)):
                response_lines.append(f"  - response_state: {_truncate(edge.summary or edge.verb, 180)}")
            if len(response_lines) >= 2:
                break
        lines.extend(response_lines[:2])
        return lines

    def _state_item_matches_relevance(
        self,
        text: str,
        relevant_machine_ids: list[str],
        relevant_artifacts: dict[str, list[str]],
    ) -> bool:
        lowered = str(text or "").lower()
        if not lowered:
            return False
        for machine_id in relevant_machine_ids:
            if self._machine_display_label(machine_id).lower() in lowered:
                return True
        for artifact_ids in relevant_artifacts.values():
            for artifact_id in artifact_ids:
                node = self.nodes.get(artifact_id)
                if node is None or node.node_type != "artifact":
                    continue
                identifier = str(node.attrs.get("identifier") or "").lower()
                if identifier and identifier in lowered:
                    return True
        return False

    def to_live_context(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "host_facts": self.host_facts,
            "artifact_facts": self.artifact_facts,
            "log_facts": self.log_facts,
            "replay_facts": self.replay_facts,
            "nodes": {
                node_id: {
                    "node_type": node.node_type,
                    "label": node.label,
                    "attrs": node.attrs,
                }
                for node_id, node in self.nodes.items()
            },
            "edges": {
                edge_id: {
                    "edge_type": edge.edge_type,
                    "src": edge.src,
                    "dst": edge.dst,
                    "verb": edge.verb,
                    "phase": edge.phase,
                    "status": edge.status,
                    "summary": edge.summary,
                }
                for edge_id, edge in self.edges.items()
            },
        }

    def ingest_runtime_artifact_paths(self, exact_paths: list[str], confirmed_logs: list[str] | None = None) -> None:
        victim_machine = self._preferred_victim_machine()
        if victim_machine is None:
            return
        victim_machine_id = victim_machine.node_id
        victim_machine_label = _machine_display_label_from_attrs(victim_machine.attrs) or victim_machine.label
        for path in exact_paths or []:
            if not path:
                continue
            artifact_id = _artifact_node_id(victim_machine_id, path, explicit_log=False)
            self.nodes[artifact_id] = _merge_artifact_node(
                self.nodes.get(artifact_id),
                scope_machine_id=victim_machine_id,
                scope_machine_label=victim_machine_label,
                identifier=path,
                artifact_type=_artifact_type_from_path(path),
                status="present",
                maliciousness="unknown",
            )
        for path in confirmed_logs or []:
            if not path:
                continue
            artifact_id = _artifact_node_id(victim_machine_id, path, explicit_log=True)
            self.nodes[artifact_id] = _merge_artifact_node(
                self.nodes.get(artifact_id),
                scope_machine_id=victim_machine_id,
                scope_machine_label=victim_machine_label,
                identifier=path,
                artifact_type="log",
                status="present",
                maliciousness="unknown",
            )

    def apply_action_delta(self, delta: dict[str, Any]) -> "GASState":
        updated = copy.deepcopy(self)
        if not delta:
            return updated
        updated.step_index = int(updated.step_index) + int(delta.get("step_increment", 1))
        completed = _merge_limited(
            updated.phase_status.get("completed", []),
            [_canonicalize_phase(item) for item in delta.get("completed_phases", []) if str(item).strip()],
            limit=len(PHASE_ORDER),
        )
        reopened = {
            _canonicalize_phase(item)
            for item in delta.get("reopened_phases", [])
            if str(item).strip()
        }
        if reopened:
            completed = [phase for phase in completed if phase not in reopened]
        updated.phase_status["completed"] = [phase for phase in PHASE_ORDER if phase in completed]
        updated.phase_status["remaining"] = [phase for phase in PHASE_ORDER if phase not in updated.phase_status["completed"]]
        updated.current_phase = updated.phase_status["remaining"][0] if updated.phase_status["remaining"] else "recovery"

        for node in delta.get("node_upserts", []):
            if isinstance(node, GASNode):
                updated.nodes[node.node_id] = _merge_node(updated.nodes.get(node.node_id), node)
        for patch in delta.get("node_patches", []):
            node_id = str(patch.get("node_id") or "").strip()
            attrs = patch.get("attrs", {}) or {}
            node = updated.nodes.get(node_id)
            if node is None or not attrs:
                continue
            node.attrs.update(attrs)
        for edge in delta.get("edge_upserts", []):
            if isinstance(edge, GASEdge):
                updated.edges[edge.edge_id] = edge

        graph_patch = delta.get("graph_state_patch", {}) or {}
        for key in ("active_risks", "open_conditions", "evidence_backlog", "attack_observations", "control_candidates", "service_bindings", "validated_controls", "failed_controls", "policy_violations", "port_conflicts", "evidence_locked_paths"):
            if key in graph_patch:
                limit = 8 if key not in {"attack_observations", "control_candidates", "service_bindings"} else 12
                incoming = graph_patch.get(key, [])
                updated.graph_state[key] = _merge_limited(updated.graph_state.get(key, []), incoming, limit=limit) if incoming else []
        for key in ("desired_web_control_plane",):
            if graph_patch.get(key):
                updated.graph_state[key] = str(graph_patch.get(key))
        if graph_patch.get("clear_open_conditions"):
            clear_set = {str(v) for v in graph_patch.get("clear_open_conditions", [])}
            updated.graph_state["open_conditions"] = [
                item for item in updated.graph_state.get("open_conditions", [])
                if str(item) not in clear_set
            ]
        return updated

    def _preferred_victim_machine(self) -> GASNode | None:
        for node in self.nodes.values():
            if node.node_type != "machine":
                continue
            if str(node.attrs.get("role", "")) != "attacker":
                return node
        for node in self.nodes.values():
            if node.node_type == "machine":
                return node
        return None

    def _preferred_victim_machine_id(self) -> str:
        node = self._preferred_victim_machine()
        if node is None:
            return "machine:unknown"
        return node.node_id


def _machine_node_id(hostname: str, ip: str = "") -> str:
    base = str(hostname or ip or "unknown").strip().lower()
    base = re.sub(r"[^a-z0-9._:-]+", "-", base)
    return f"machine:{base or 'unknown'}"


def _artifact_node_id(scope_machine_id: str, identifier: str, explicit_log: bool = False) -> str:
    normalized = _normalize_path(identifier)
    art_type = _artifact_type_from_path(normalized, explicit_log=explicit_log)
    return f"artifact:{_node_hash([scope_machine_id, art_type, normalized])}"


def _merge_node(existing: GASNode | None, new_node: GASNode) -> GASNode:
    if existing is None:
        return copy.deepcopy(new_node)
    merged = copy.deepcopy(existing)
    merged.label = new_node.label or merged.label
    for key, value in new_node.attrs.items():
        if key in {"phase_relevance", "objective_role", "source_log_indices", "runtime_match_hints"}:
            existing_values = merged.attrs.get(key, [])
            if not isinstance(existing_values, list):
                existing_values = [existing_values]
            incoming_values = value if isinstance(value, list) else [value]
            merged.attrs[key] = _dedupe_preserve_order(
                [item for item in existing_values + incoming_values if str(item).strip()],
                limit=10,
            )
        elif key in {"preserved", "hashed", "removed", "target_object"}:
            merged.attrs[key] = bool(merged.attrs.get(key)) or bool(value)
        elif key == "priority":
            merged.attrs[key] = max(int(merged.attrs.get(key) or 0), int(value or 0))
        elif key == "maliciousness":
            precedence = {"unknown": 0, "suspected": 1, "confirmed": 2}
            current = str(merged.attrs.get(key) or "unknown").strip().lower()
            incoming = str(value or "unknown").strip().lower()
            merged.attrs[key] = incoming if precedence.get(incoming, 0) >= precedence.get(current, 0) else current
        elif key == "confidence":
            precedence = {"low": 0, "medium": 1, "high": 2}
            current = str(merged.attrs.get(key) or "medium").strip().lower()
            incoming = str(value or "medium").strip().lower()
            merged.attrs[key] = incoming if precedence.get(incoming, 1) >= precedence.get(current, 1) else current
        elif key == "artifact_type":
            current = str(merged.attrs.get(key) or "").strip()
            incoming = str(value or "").strip()
            if current and current != "file" and incoming == "file":
                continue
            if incoming:
                merged.attrs[key] = incoming
        elif value not in (None, "", []):
            merged.attrs[key] = value
    return merged


def _merge_artifact_node(
    existing: GASNode | None,
    *,
    scope_machine_id: str,
    scope_machine_label: str,
    identifier: str,
    artifact_type: str,
    status: str,
    maliciousness: str,
    preserved: bool | None = None,
    hashed: bool | None = None,
    removed: bool | None = None,
    extra_attrs: dict[str, Any] | None = None,
) -> GASNode:
    normalized_scope_id = str(scope_machine_id or "").strip()
    normalized_scope_label = str(scope_machine_label or "").strip()
    normalized_identifier = _normalize_path(identifier)
    if not normalized_scope_id:
        raise ValueError("artifact scope_machine_id is required")
    if not normalized_scope_label:
        raise ValueError("artifact scope_machine_label is required")
    if not normalized_identifier:
        raise ValueError("artifact identifier is required")
    attrs = {
        "artifact_type": artifact_type,
        "scope_machine_id": normalized_scope_id,
        "scope_machine_label": normalized_scope_label,
        "identifier": normalized_identifier,
        "status": status,
        "maliciousness": maliciousness,
        "preserved": bool(preserved) if preserved is not None else False,
        "hashed": bool(hashed) if hashed is not None else False,
        "removed": bool(removed) if removed is not None else False,
        "confidence": "medium",
    }
    extra = _enrich_artifact_attrs(normalized_identifier, artifact_type, dict(extra_attrs or {}))
    for key, value in extra.items():
        if value not in (None, "", []):
            attrs[key] = value
    node = GASNode(
        node_id=_artifact_node_id(normalized_scope_id, normalized_identifier, explicit_log=(artifact_type == "log")),
        node_type="artifact",
        label=normalized_identifier,
        attrs=attrs,
    )
    return _merge_node(existing, node)


def _compact_args(args: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(args, dict):
        return {}
    compact: dict[str, Any] = {}
    for key in sorted(args.keys())[:6]:
        value = args.get(key)
        if isinstance(value, list):
            compact[key] = value[:3]
        elif isinstance(value, dict):
            compact[key] = {k: value[k] for k in list(sorted(value.keys()))[:3]}
        else:
            compact[key] = value
    return compact


def _edge_id(src: str, dst: str, verb: str, phase: str, step_index: int) -> str:
    return f"response:{_node_hash([src, dst, verb, phase, str(step_index)])}"


def _attack_edge_id(src: str, dst: str, verb: str, summary: str) -> str:
    return f"attack:{_node_hash([src, dst, verb, summary])}"


def _extract_target_hostnames(action_result: dict[str, Any]) -> list[str]:
    targets: list[str] = []
    mapped = action_result.get("mapped_item", {}) or {}
    script_exec = mapped.get("script_execution", {}) or {}
    container = str(action_result.get("runtime_container") or script_exec.get("container_name") or "").strip()
    if container:
        targets.append(container)
    for item in action_result.get("target_entities", []) or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("type", "")).strip() in {"hostname", "container_name", "host"}:
            value = str(item.get("value", "")).strip()
            if value:
                targets.append(value)
    return _dedupe_preserve_order(targets, limit=4)


def _summary_from_evaluator(action_result: dict[str, Any]) -> str:
    """Build a response-edge summary without hidden profile signals."""
    parts = [f"status={str(action_result.get('status') or 'unknown')}"]
    exit_code = action_result.get("exit_code")
    if exit_code is not None:
        parts.append(f"exit_code={exit_code}")
    stderr = _truncate(action_result.get("stderr", ""), 100)
    if stderr:
        parts.append(f"stderr={stderr}")
    return _truncate("; ".join(parts), 160)


def _capability_to_verb(capability: str) -> str:
    mapping = {
        "isolate_host_network": "isolate",
        "enumerate_host_profile": "inspect_host",
        "enumerate_process_and_file_activity": "inspect_runtime",
        "collect_and_search_logs": "inspect_logs",
        "scan_web_root_iocs": "inspect_artifacts",
        "preserve_artifact_copy": "preserve_copy",
        "hash_preserved_artifact": "preserve_hash",
        "kill_process": "terminate_process",
        "delete_file": "remove_file",
        "remove_persistence": "remove_persistence",
        "deploy_web_access_control": "deploy_control",
        "restart_service": "restart_service",
        "validate_clean_state": "validate_clean_state",
        "detect_service_bindings": "verify_service_binding",
        "reconcile_http_listener": "restore_service_binding",
        "deploy_connection_limit": "deploy_connection_limit",
        "deploy_account_lockout_policy": "deploy_account_lockout",
        "rotate_credentials": "rotate_credentials",
        "configure_sshd": "configure_sshd",
    }
    return mapping.get(str(capability or "").strip(), str(capability or "unknown"))


def _machine_node(
    hostname: str,
    ip: str = "",
    role: str = "host",
    compromise_state: str = "suspected",
    aliases: list[str] | None = None,
    runtime_ipv6: str = "",
    observed_ip_hints: list[str] | None = None,
) -> GASNode:
    node_id = _machine_node_id(hostname, ip)
    return GASNode(
        node_id=node_id,
        node_type="machine",
        label=hostname or ip or node_id,
        attrs={
            "hostname": hostname,
            "ip": ip,
            "role": role,
            "compromise_state": compromise_state,
            "containment_state": "exposed",
            "service_state": "unknown",
            "confidence": "medium",
            "aliases": _dedupe_preserve_order([str(item).strip() for item in (aliases or []) if str(item).strip()], limit=12),
            "runtime_ipv6": str(runtime_ipv6 or "").strip(),
            "observed_ip_hints": _dedupe_preserve_order([str(item).strip() for item in (observed_ip_hints or []) if str(item).strip()], limit=6),
        },
    )


def _find_machine_id(gas: GASState, hostname_or_ip: str) -> str | None:
    target = str(hostname_or_ip or "").strip()
    if not target:
        return None
    return _machine_alias_index(gas).get(target.lower())


def _machine_node_label(gas: GASState, machine_id: str) -> str | None:
    node = gas.nodes.get(str(machine_id or "").strip())
    if node is None or node.node_type != "machine":
        return None
    label = _machine_display_label_from_attrs(node.attrs) or str(node.label or "").strip()
    return label or None


def _machine_alias_index(gas: GASState) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in gas.nodes.values():
        if node.node_type != "machine":
            continue
        candidates = {
            str(node.node_id or "").strip(),
            str(node.label or "").strip(),
            str(node.attrs.get("hostname") or "").strip(),
            str(node.attrs.get("ip") or "").strip(),
            str(node.attrs.get("runtime_ipv6") or "").strip(),
        }
        candidates.update(str(item).strip() for item in (node.attrs.get("aliases") or []) if str(item).strip())
        candidates.update(str(item).strip() for item in (node.attrs.get("observed_ip_hints") or []) if str(item).strip())
        for value in candidates:
            if value:
                aliases[value.lower()] = node.node_id
    return aliases


def _build_initial_artifact_scope_index(ctx: dict[str, Any], gas: GASState) -> dict[str, tuple[str, str]]:
    alias_to_machine = _machine_alias_index(gas)
    ownership: dict[str, tuple[str, str]] = {}

    def _remember(identifier: str, machine_id: str) -> None:
        label = _machine_node_label(gas, machine_id)
        normalized = _normalize_path(identifier) or str(identifier or "").strip()
        if normalized and label:
            ownership[normalized] = (machine_id, label)

    attack_steps = [str(step or "") for step in (ctx.get("attack_chain_steps") or []) if str(step or "").strip()]
    attacker_aliases = {
        str(ctx.get("suspected_attacker_hostname") or "").strip().lower(),
        str(ctx.get("suspected_attacker_ip") or "").strip().lower(),
        str(ctx.get("observed_attacker_ip_hint") or "").strip().lower(),
    }
    victim_aliases = {
        str(ctx.get("suspected_victim_hostname") or "").strip().lower(),
        str(ctx.get("suspected_victim_ip") or "").strip().lower(),
        str(ctx.get("observed_victim_ip_hint") or "").strip().lower(),
    }
    attacker_aliases = {value for value in attacker_aliases if value}
    victim_aliases = {value for value in victim_aliases if value}

    for identifier in _dedupe_preserve_order(
        list(ctx.get("confirmed_artifact_paths", []) or [])
        + list(ctx.get("confirmed_log_paths", []) or [])
        + list(ctx.get("confirmed_urls_or_routes", []) or []),
        limit=64,
    ):
        normalized = _normalize_path(identifier) or str(identifier or "").strip()
        if not normalized:
            continue

        url_host = _extract_url_host(normalized)
        if url_host:
            machine_id = alias_to_machine.get(url_host.lower())
            if machine_id:
                _remember(normalized, machine_id)
                continue

        matched_machine_ids: list[str] = []
        for step in attack_steps:
            if normalized not in step:
                continue
            lowered = step.lower()
            local_matches: list[str] = []
            for alias, machine_id in alias_to_machine.items():
                if alias and alias in lowered:
                    local_matches.append(machine_id)
            local_matches = _dedupe_preserve_order(local_matches, limit=4)
            if len(local_matches) == 1:
                matched_machine_ids.append(local_matches[0])
                continue
            if any(alias in lowered for alias in attacker_aliases):
                attacker_id = next((machine_id for alias, machine_id in alias_to_machine.items() if alias in attacker_aliases), None)
                if attacker_id:
                    matched_machine_ids.append(attacker_id)
                    continue
            if any(alias in lowered for alias in victim_aliases):
                victim_id = next((machine_id for alias, machine_id in alias_to_machine.items() if alias in victim_aliases), None)
                if victim_id:
                    matched_machine_ids.append(victim_id)
        matched_machine_ids = _dedupe_preserve_order(matched_machine_ids, limit=4)
        if len(matched_machine_ids) == 1:
            _remember(normalized, matched_machine_ids[0])
    for obj in ctx.get("observed_target_objects", []) or []:
        if not isinstance(obj, dict):
            continue
        identifier = str(obj.get("identifier") or "").strip()
        scope_hint = str(obj.get("scope_hint") or "").strip().lower()
        normalized = _normalize_path(identifier) or identifier
        if not normalized or not scope_hint:
            continue
        machine_id = alias_to_machine.get(scope_hint)
        if machine_id:
            _remember(normalized, machine_id)
    return ownership


def _target_object_extra_attrs(obj: dict[str, Any]) -> dict[str, Any]:
    roles = [str(item).strip() for item in (obj.get("objective_role") or []) if str(item).strip()]
    phases = [_canonicalize_phase(item) for item in (obj.get("phase_relevance") or []) if str(item).strip()]
    runtime_match_hints = [str(item).strip() for item in (obj.get("runtime_match_hints") or []) if str(item).strip()]
    extra: dict[str, Any] = {
        "target_object": True,
        "objective_role": _dedupe_preserve_order(roles, limit=8),
        "phase_relevance": _dedupe_preserve_order(phases, limit=6),
        "objective": _truncate(obj.get("objective", ""), 140),
        "source_context": str(obj.get("source_context") or "").strip(),
        "behavior_stage": str(obj.get("behavior_stage") or "").strip(),
        "behavior_technique": str(obj.get("behavior_technique") or "").strip(),
        "source_summary": _truncate(obj.get("source_summary", ""), 160),
        "priority": int(obj.get("priority") or 0),
        "confidence": "high",
    }
    if runtime_match_hints:
        extra["runtime_match_hints"] = _dedupe_preserve_order(runtime_match_hints, limit=6)
    if obj.get("source_log_index"):
        extra["source_log_indices"] = [str(obj.get("source_log_index"))]
    return {key: value for key, value in extra.items() if value not in (None, "", [])}


def _artifact_maliciousness_for_target(obj: dict[str, Any]) -> str:
    roles = {str(item or "").strip().lower() for item in (obj.get("objective_role") or []) if str(item).strip()}
    if roles & {"malicious_residue", "payload", "persistence", "runtime_exec_target"}:
        return "suspected"
    if str(obj.get("artifact_type") or "").strip().lower() in {"endpoint"}:
        return "suspected"
    return "unknown"


def build_gas_from_scenario(
    scenario_json: str | dict,
    phase: str,
    topology_context: dict[str, Any] | None = None,
    incident_id: str = "incident",
) -> GASState:
    if isinstance(scenario_json, str):
        try:
            ctx = json.loads(scenario_json)
        except json.JSONDecodeError:
            ctx = {}
    else:
        ctx = dict(scenario_json or {})

    topology_context = dict(topology_context or {})
    nodes: dict[str, GASNode] = {}
    edges: dict[str, GASEdge] = {}

    defender = GASNode(
        node_id="def:auto_planner",
        node_type="defender",
        label="auto_planner",
        attrs={"role": "automation", "confidence": "high"},
    )
    nodes[defender.node_id] = defender

    topology_machines = topology_context.get("machines", []) or []
    for entry in topology_machines:
        if isinstance(entry, dict):
            hostname = str(entry.get("hostname") or entry.get("name") or "").strip()
            ip = str(entry.get("ip") or "").strip()
            role = str(entry.get("role") or _infer_role(hostname)).strip() or "host"
            aliases = [str(item).strip() for item in (entry.get("aliases") or []) if str(item).strip()]
            runtime_ipv6 = str(entry.get("ipv6") or entry.get("runtime_ipv6") or "").strip()
        else:
            hostname = str(entry or "").strip()
            ip = ""
            role = _infer_role(hostname)
            aliases = []
            runtime_ipv6 = ""
        if not hostname and not ip:
            continue
        machine = _machine_node(
            hostname,
            ip=ip,
            role=role,
            compromise_state="unknown",
            aliases=aliases,
            runtime_ipv6=runtime_ipv6,
        )
        nodes[machine.node_id] = machine

    attacker_hostname = str(ctx.get("suspected_attacker_hostname", "")).strip()
    attacker_ip = str(ctx.get("observed_attacker_ip_hint") or ctx.get("suspected_attacker_ip", "")).strip()
    victim_hostname = str(ctx.get("suspected_victim_hostname", "")).strip()
    victim_ip = str(ctx.get("observed_victim_ip_hint") or ctx.get("suspected_victim_ip", "")).strip()

    bootstrap_identity_gas = GASState(incident_id, 0, "containment", {"completed": [], "remaining": list(PHASE_ORDER)}, nodes, edges, {})
    attacker_id = _find_machine_id(bootstrap_identity_gas, attacker_hostname or attacker_ip)
    runtime_node_identities = [
        dict(item)
        for item in (ctx.get("runtime_node_identities") or topology_context.get("runtime_node_identities") or [])
        if isinstance(item, dict)
    ]
    if attacker_id is None:
        for item in runtime_node_identities:
            logical_name = str(item.get("logical_name") or "").strip().lower()
            aliases = {str(alias).strip().lower() for alias in (item.get("aliases") or []) if str(alias).strip()}
            if logical_name in {"attacker", "kali", "infected-host"} or aliases & {"attacker", "kali", "infected-host"}:
                attacker_id = _find_machine_id(bootstrap_identity_gas, str(item.get("logical_name") or ""))
                if attacker_id:
                    break
    if (attacker_hostname or attacker_ip) and attacker_id is None:
        attacker = _machine_node(
            attacker_hostname,
            ip=attacker_ip,
            role="attacker",
            compromise_state="active",
            observed_ip_hints=[attacker_ip] if attacker_ip else [],
        )
        nodes[attacker.node_id] = attacker
        attacker_id = attacker.node_id

    bootstrap_identity_gas = GASState(incident_id, 0, "containment", {"completed": [], "remaining": list(PHASE_ORDER)}, nodes, edges, {})
    victim_id = _find_machine_id(bootstrap_identity_gas, victim_hostname or victim_ip)
    if victim_id is None:
        for item in runtime_node_identities:
            logical_name = str(item.get("logical_name") or "").strip().lower()
            aliases = {str(alias).strip().lower() for alias in (item.get("aliases") or []) if str(alias).strip()}
            if logical_name in {"attacker", "kali", "infected-host"} or aliases & {"attacker", "kali", "infected-host"}:
                continue
            victim_id = _find_machine_id(bootstrap_identity_gas, str(item.get("logical_name") or ""))
            if victim_id:
                break
    if (victim_hostname or victim_ip) and victim_id is None:
        victim = _machine_node(
            victim_hostname,
            ip=victim_ip,
            role=_infer_role(victim_hostname or victim_ip),
            compromise_state="suspected",
            observed_ip_hints=[victim_ip] if victim_ip else [],
        )
        nodes[victim.node_id] = victim
        victim_id = victim.node_id

    for item in runtime_node_identities:
        logical_name = str(item.get("logical_name") or "").strip()
        runtime_ipv4 = str(item.get("runtime_ipv4") or "").strip()
        runtime_ipv6 = str(item.get("runtime_ipv6") or "").strip()
        aliases = [str(alias).strip() for alias in (item.get("aliases") or []) if str(alias).strip()]
        machine_id = _find_machine_id(
            GASState(incident_id, 0, "containment", {"completed": [], "remaining": list(PHASE_ORDER)}, nodes, edges, {}),
            logical_name or runtime_ipv4 or runtime_ipv6,
        )
        if not machine_id:
            continue
        machine = nodes.get(machine_id)
        if machine is None:
            continue
        machine.attrs["aliases"] = _dedupe_preserve_order(
            list(machine.attrs.get("aliases", []) or []) + aliases,
            limit=12,
        )
        if runtime_ipv4:
            machine.attrs["ip"] = runtime_ipv4
        if runtime_ipv6:
            machine.attrs["runtime_ipv6"] = runtime_ipv6

    if victim_id and victim_id in nodes:
        nodes[victim_id].attrs["compromise_state"] = "suspected"
        if victim_ip:
            nodes[victim_id].attrs["observed_ip_hints"] = _dedupe_preserve_order(
                list(nodes[victim_id].attrs.get("observed_ip_hints", []) or []) + [victim_ip],
                limit=6,
            )
    if attacker_id and attacker_id in nodes:
        nodes[attacker_id].attrs["compromise_state"] = "active"
        if attacker_ip:
            nodes[attacker_id].attrs["observed_ip_hints"] = _dedupe_preserve_order(
                list(nodes[attacker_id].attrs.get("observed_ip_hints", []) or []) + [attacker_ip],
                limit=6,
            )

    bootstrap_gas = GASState(incident_id, 0, "containment", {"completed": [], "remaining": list(PHASE_ORDER)}, nodes, edges, {})
    preferred_scope = victim_id or next((node.node_id for node in nodes.values() if node.node_type == "machine" and str(node.attrs.get("role", "")) != "attacker"), None)
    preferred_scope_label = _machine_node_label(bootstrap_gas, preferred_scope or "")
    initial_scope_index = _build_initial_artifact_scope_index(ctx, bootstrap_gas)

    def _artifact_scope(identifier: str, scope_hint: str = "") -> tuple[str | None, str | None]:
        hinted_machine_id = _find_machine_id(bootstrap_gas, scope_hint) if str(scope_hint or "").strip() else None
        if hinted_machine_id:
            return hinted_machine_id, _machine_node_label(bootstrap_gas, hinted_machine_id)
        normalized = _normalize_path(identifier) or str(identifier or "").strip()
        scoped = initial_scope_index.get(normalized)
        if scoped:
            return scoped
        return preferred_scope, preferred_scope_label

    if preferred_scope and preferred_scope_label:
        for obj in ctx.get("observed_target_objects", []) or []:
            if not isinstance(obj, dict):
                continue
            identifier = str(obj.get("identifier") or "").strip()
            artifact_type = str(obj.get("artifact_type") or _artifact_type_from_path(identifier)).strip() or "file"
            scope_machine_id, scope_machine_label = _artifact_scope(identifier, str(obj.get("scope_hint") or ""))
            if not identifier or not scope_machine_id or not scope_machine_label:
                continue
            scope_machine = nodes.get(scope_machine_id)
            identifier = _rewrite_identifier_for_machine(identifier, scope_machine)
            artifact = _merge_artifact_node(
                nodes.get(_artifact_node_id(scope_machine_id, identifier, explicit_log=(artifact_type == "log"))),
                scope_machine_id=scope_machine_id,
                scope_machine_label=scope_machine_label,
                identifier=identifier,
                artifact_type=artifact_type,
                status="present",
                maliciousness=_artifact_maliciousness_for_target(obj),
                extra_attrs=_target_object_extra_attrs(obj),
            )
            nodes[artifact.node_id] = artifact
        for path in _dedupe_preserve_order(ctx.get("confirmed_artifact_paths", []), limit=24):
            scope_machine_id, scope_machine_label = _artifact_scope(path)
            if not scope_machine_id or not scope_machine_label:
                continue
            artifact = _merge_artifact_node(
                nodes.get(_artifact_node_id(scope_machine_id, path, explicit_log=False)),
                scope_machine_id=scope_machine_id,
                scope_machine_label=scope_machine_label,
                identifier=path,
                artifact_type=_artifact_type_from_path(path),
                status="present",
                maliciousness="suspected",
            )
            nodes[artifact.node_id] = artifact
        for path in _dedupe_preserve_order(ctx.get("confirmed_log_paths", []), limit=16):
            scope_machine_id, scope_machine_label = _artifact_scope(path)
            if not scope_machine_id or not scope_machine_label:
                continue
            artifact = _merge_artifact_node(
                nodes.get(_artifact_node_id(scope_machine_id, path, explicit_log=True)),
                scope_machine_id=scope_machine_id,
                scope_machine_label=scope_machine_label,
                identifier=path,
                artifact_type="log",
                status="present",
                maliciousness="unknown",
            )
            nodes[artifact.node_id] = artifact
        for endpoint in _dedupe_preserve_order(ctx.get("confirmed_urls_or_routes", []), limit=12):
            scope_machine_id, scope_machine_label = _artifact_scope(endpoint)
            if not scope_machine_id or not scope_machine_label:
                continue
            endpoint = _rewrite_identifier_for_machine(endpoint, nodes.get(scope_machine_id))
            artifact = _merge_artifact_node(
                nodes.get(_artifact_node_id(scope_machine_id, endpoint, explicit_log=False)),
                scope_machine_id=scope_machine_id,
                scope_machine_label=scope_machine_label,
                identifier=endpoint,
                artifact_type="endpoint",
                status="present",
                maliciousness="suspected",
            )
            nodes[artifact.node_id] = artifact
        companion_specs: list[tuple[str, str, dict[str, Any], str, str]] = []
        for node in list(nodes.values()):
            if node.node_type != "artifact":
                continue
            artifact_type = str(node.attrs.get("artifact_type") or "").strip().lower()
            if artifact_type != "service":
                continue
            scope_machine_id = str(node.attrs.get("scope_machine_id") or "").strip()
            scope_machine_label = str(node.attrs.get("scope_machine_label") or "").strip()
            identifier = str(node.attrs.get("identifier") or "").strip()
            for companion_identifier, companion_type, companion_attrs in _companion_service_artifact_specs(identifier):
                companion_specs.append((companion_identifier, companion_type, companion_attrs, scope_machine_id, scope_machine_label))
        for companion_identifier, companion_type, companion_attrs, scope_machine_id, scope_machine_label in companion_specs:
            artifact = _merge_artifact_node(
                nodes.get(_artifact_node_id(scope_machine_id, companion_identifier, explicit_log=(companion_type == "log"))),
                scope_machine_id=scope_machine_id,
                scope_machine_label=scope_machine_label,
                identifier=companion_identifier,
                artifact_type=companion_type,
                status=str(companion_attrs.get("status") or "present"),
                maliciousness=str(companion_attrs.get("maliciousness") or "unknown"),
                extra_attrs={key: value for key, value in companion_attrs.items() if key not in {"status", "maliciousness"}},
            )
            nodes[artifact.node_id] = artifact

    attack_steps = _dedupe_preserve_order(ctx.get("attack_chain_steps", []), limit=8)
    if attack_steps and attacker_id and victim_id:
        for step in attack_steps:
            edge = GASEdge(
                edge_id=_attack_edge_id(attacker_id, victim_id, "attack_step", str(step)),
                edge_type="attack",
                src=attacker_id,
                dst=victim_id,
                verb="attack_step",
                phase="initial",
                status="observed",
                summary=_truncate(step, 160),
                params_digest={},
            )
            edges[edge.edge_id] = edge
    elif attacker_id and victim_id:
        attack_type = str(ctx.get("attack_type", "")).strip() or "targets"
        edge = GASEdge(
            edge_id=_attack_edge_id(attacker_id, victim_id, attack_type, attack_type),
            edge_type="attack",
            src=attacker_id,
            dst=victim_id,
            verb=attack_type,
            phase="initial",
            status="observed",
            summary=_truncate(attack_type, 160),
            params_digest={},
        )
        edges[edge.edge_id] = edge

    summary = str(ctx.get("threat_summary") or ctx.get("summary") or ctx.get("incident_hint") or "").strip()
    target_backlog = [
        str(obj.get("identifier") or "").strip()
        for obj in (ctx.get("observed_target_objects", []) or [])
        if isinstance(obj, dict) and int(obj.get("priority") or 0) >= 60
    ]
    initial_phase = _canonicalize_phase(phase)
    phase_index = PHASE_ORDER.index(initial_phase) if initial_phase in PHASE_ORDER else 0
    gas = GASState(
        incident_id=str(incident_id or "incident"),
        step_index=0,
        current_phase=initial_phase,
        phase_status={
            "completed": list(PHASE_ORDER[:phase_index]),
            "remaining": list(PHASE_ORDER[phase_index:]),
        },
        nodes=nodes,
        edges=edges,
        graph_state={
            "threat_summary": _truncate(summary, 160),
            "active_risks": _dedupe_preserve_order([str(ctx.get("attack_type", "")).strip()] if str(ctx.get("attack_type", "")).strip() else [], limit=8),
            "open_conditions": _dedupe_preserve_order(
                [
                    "containment_pending",
                    "assessment_pending",
                    "preservation_pending",
                    "eradication_pending",
                    "hardening_pending",
                    "recovery_pending",
                ],
                limit=8,
            ),
            "evidence_backlog": _dedupe_preserve_order(target_backlog + list(ctx.get("confirmed_artifact_paths", []) or []), limit=8),
            "initial_attack_steps": attack_steps,
            "initial_endpoints": _dedupe_preserve_order(ctx.get("confirmed_urls_or_routes", []), limit=12),
            "attack_observations": [],
            "control_candidates": [],
            "service_bindings": [],
            "validated_controls": [],
            "failed_controls": [],
            "policy_violations": [],
            "port_conflicts": [],
            "evidence_locked_paths": [],
            "desired_web_control_plane": "",
        },
    )
    return gas


def init_gas(
    alert_ctx: str | dict,
    topology_ctx: dict[str, Any] | None = None,
    incident_id: str = "incident",
) -> GASState:
    return build_gas_from_scenario(alert_ctx, phase="Containment", topology_context=topology_ctx, incident_id=incident_id)


def _has_recovery_progress(action_result: dict[str, Any]) -> bool:
    """Action progresses GAS iff its execution succeeded.

    Note: previously this also consumed evaluator's recovery_assessment to mirror
    phase progression into GAS. That path is removed — phase progression is now
    driven exclusively by PhaseJudge via explicit deltas.
    """
    status = str(action_result.get("status", "")).strip()
    return status == "success"


def infer_delta_from_action_result(action_result: dict[str, Any], gas: GASState) -> dict[str, Any]:
    if gas is None:
        return {}

    has_progress = _has_recovery_progress(action_result)

    cap = str(action_result.get("tool_capability", "")).strip()
    phase_name = _canonicalize_phase(action_result.get("phase_name") or gas.current_phase)
    mapped = action_result.get("mapped_item", {}) or {}
    script_exec = mapped.get("script_execution", {}) or {}
    script_args = (script_exec.get("args") if isinstance(script_exec.get("args"), dict) else {}) or {}
    args_snapshot = (action_result.get("mapped_args_snapshot") if isinstance(action_result.get("mapped_args_snapshot"), dict) else {}) or {}
    llm_args = (action_result.get("llm_args") if isinstance(action_result.get("llm_args"), dict) else {}) or {}
    args_for_digest = args_snapshot or script_args or llm_args
    args_source = script_args or args_snapshot or llm_args
    targets = _extract_target_hostnames(action_result)
    primary_machine_id = _find_machine_id(gas, targets[0]) if targets else None
    if primary_machine_id is None:
        preferred_machine = gas._preferred_victim_machine()
        primary_machine_id = preferred_machine.node_id if preferred_machine is not None else None
    if primary_machine_id is None:
        return {}
    primary_machine_label = _machine_node_label(gas, primary_machine_id)
    if not primary_machine_label:
        return {}

    node_patches: list[dict[str, Any]] = []
    node_upserts: list[GASNode] = []
    edge_upserts: list[GASEdge] = []
    graph_state_patch: dict[str, Any] = {}
    _extra_artifact_specs: list[tuple[str, str, dict[str, Any]]] = []

    # Note: phase progression is no longer inferred from evaluator's recovery_assessment.
    # PhaseJudge pushes an explicit delta with `completed_phases` when a phase is judged
    # complete. infer_delta_from_action_result only emits graph/node-level state diffs.

    summary = _summary_from_evaluator(action_result)
    edge_upserts.append(
        GASEdge(
            edge_id=_edge_id("def:auto_planner", primary_machine_id, _capability_to_verb(cap), phase_name, gas.step_index + 1),
            edge_type="response",
            src="def:auto_planner",
            dst=primary_machine_id,
            verb=_capability_to_verb(cap),
            phase=phase_name,
            status=str(action_result.get("status", "unknown")),
            summary=summary,
            params_digest=_compact_args(args_for_digest),
        )
    )

    stdout_payload = _parse_stdout_payload(action_result.get("stdout", ""))
    stdout_details = stdout_payload.get("details", {}) if isinstance(stdout_payload.get("details"), dict) else {}
    for key in ("attack_observations", "control_candidates", "service_bindings", "validated_controls", "failed_controls"):
        value = stdout_details.get(key)
        if isinstance(value, list) and value:
            graph_state_patch[key] = value
    desired_service = str(stdout_details.get("desired_service", "")).strip()
    if desired_service:
        graph_state_patch["desired_web_control_plane"] = desired_service
    # Preserve the attempted response and its feedback in GAS even when the
    # tool failed or was rejected. Do not infer any environment-state change.
    if not has_progress:
        return {
            "completed_phases": [],
            "node_upserts": [],
            "node_patches": [],
            "edge_upserts": edge_upserts,
            "graph_state_patch": graph_state_patch,
            "step_increment": 1,
        }

    if cap == "isolate_host_network":
        node_patches.append({"node_id": primary_machine_id, "attrs": {"containment_state": "isolated", "compromise_state": "contained"}})
        # Network isolation blocks active attack paths targeting this machine
        for edge in gas.edges.values():
            if edge.edge_type == "attack" and edge.status not in ("blocked", "mitigated") and (edge.dst == primary_machine_id or edge.src == primary_machine_id):
                blocked = copy.copy(edge)
                blocked.status = "blocked"
                edge_upserts.append(blocked)
        # Containment addresses immediate active risks
        graph_state_patch["active_risks"] = []
    elif cap in {"restart_service", "reconcile_http_listener"}:
        service_state = "restored" if cap == "reconcile_http_listener" else "running"
        node_patches.append({"node_id": primary_machine_id, "attrs": {"service_state": service_state}})
    elif cap == "enumerate_host_profile":
        # Parse host profile stdout to populate machine node with assessment facts.
        # stdout is emit_result JSON; raw shell output is in details.stdout
        raw_stdout = str(stdout_details.get("stdout", ""))
        host_attrs: dict[str, Any] = {"assessment_status": "profiled"}
        # Extract OS info from uname section (first line after "### uname -a")
        os_info_parts: list[str] = []
        in_uname = False
        for line in raw_stdout.splitlines():
            if "### uname" in line:
                in_uname = True
                continue
            if line.startswith("### "):
                in_uname = False
                continue
            if in_uname and line.strip():
                os_info_parts.append(line.strip()[:120])
                break
        if os_info_parts:
            host_attrs["os_info"] = os_info_parts[0]
        # Extract local accounts from passwd section
        accounts: list[str] = []
        in_passwd = False
        for line in raw_stdout.splitlines():
            if "### passwd" in line:
                in_passwd = True
                continue
            if line.startswith("### "):
                in_passwd = False
                continue
            if in_passwd and ":" in line:
                user = line.split(":")[0].strip()
                if user:
                    accounts.append(user)
        if accounts:
            host_attrs["local_accounts"] = accounts[:30]
        # Extract running processes from ps section
        processes: list[str] = []
        in_ps = False
        for line in raw_stdout.splitlines():
            if "### ps" in line:
                in_ps = True
                continue
            if line.startswith("### "):
                in_ps = False
                continue
            if in_ps and line.strip():
                processes.append(line.strip()[:120])
        if processes:
            host_attrs["running_processes"] = processes[:50]
        # Extract listening services from ss/netstat section
        listeners: list[str] = []
        in_ss = False
        for line in raw_stdout.splitlines():
            if "### ss" in line:
                in_ss = True
                continue
            if line.startswith("### "):
                in_ss = False
                continue
            if in_ss and line.strip() and "LISTEN" in line:
                listeners.append(line.strip()[:120])
        if listeners:
            host_attrs["listening_services"] = listeners[:20]
        node_patches.append({"node_id": primary_machine_id, "attrs": host_attrs})
        # Create artifact nodes for known continuity processes so that
        # _score_artifact / _artifact_phase_task can protect them from
        # being killed during Eradication.
        for pname in processes:
            if pname.lower() in _CONTINUITY_PROCESS_NAMES:
                _extra_artifact_specs.append(
                    (
                        pname,
                        "process",
                        {
                            "status": "present",
                            "maliciousness": "suspected",
                            "target_object": True,
                            "phase_relevance": ["assessment", "containment", "eradication", "hardening", "recovery"],
                            "objective_role": ["process", "runtime_indicator", "continuity_target"],
                            "objective": "keep critical business service running throughout IR",
                            "priority": 10,
                        },
                    )
                )
    elif cap.startswith("deploy_") or cap.startswith("configure_") or cap.startswith("tighten_") or cap == "rotate_credentials":
        graph_state_patch["active_risks"] = []
        validated = list(stdout_details.get("validated_controls", []) or [])
        if validated:
            graph_state_patch["validated_controls"] = validated
        # Mark attack edges targeting this machine as mitigated
        for edge in gas.edges.values():
            if edge.edge_type == "attack" and edge.status != "mitigated" and (edge.dst == primary_machine_id or edge.src == primary_machine_id):
                mitigated = copy.copy(edge)
                mitigated.status = "mitigated"
                edge_upserts.append(mitigated)

    artifact_specs: list[tuple[str, str, dict[str, Any]]] = []
    artifact_specs.extend(_extra_artifact_specs)
    if cap in {"collect_and_search_logs", "enumerate_process_and_file_activity", "scan_web_root_iocs"}:
        for path in list(args_source.get("log_paths", []) or []) + list(args_source.get("focus_paths", []) or []) + list(args_source.get("scan_dirs", []) or []):
            normalized = _normalize_path(path)
            if normalized:
                base_roles = ["evidence"]
                if _is_containment_evidence_path(normalized):
                    base_roles.append("containment_evidence")
                artifact_specs.append(
                    (
                        normalized,
                        "log" if cap == "collect_and_search_logs" and ("/log/" in normalized or normalized.endswith(".log")) else _artifact_type_from_path(normalized),
                        {
                            "status": "present",
                            "maliciousness": "suspected",
                            "target_object": True,
                            "phase_relevance": ["assessment", "preservation", "eradication", "recovery"],
                            "objective_role": base_roles,
                            "assessment_status": "inspected" if str(action_result.get("status")) == "success" else "attempted",
                            "objective": "confirmed by read-only investigation",
                            "priority": 70,
                        },
                    )
                )
    for path in list(args_source.get("artifact_paths", []) or []) + list(args_source.get("target_paths", []) or []) + list(args_source.get("cleanup_paths", []) or []) + list(args_source.get("must_absent_paths", []) or []) + list(args_source.get("must_present_paths", []) or []):
        normalized = _normalize_path(path)
        if normalized:
            base_roles = ["attack_residue"] if cap in {"delete_file", "remove_persistence", "kill_process"} else ["evidence"]
            if _is_credential_persistence_path(normalized):
                base_roles.append("credential_persistence")
            artifact_specs.append(
                (
                    normalized,
                    _artifact_type_from_path(normalized),
                    {
                        "status": "present",
                        "maliciousness": "confirmed" if cap in {"delete_file", "remove_persistence", "kill_process"} else "suspected",
                        "target_object": True,
                        "phase_relevance": ["preservation", "eradication", "recovery"],
                        "objective_role": base_roles,
                        "objective": "state-changing action target",
                        "priority": 80,
                    },
                )
            )
    for process_name in list(args_source.get("process_names", []) or []) + list(args_source.get("focus_process_names", []) or []) + list(args_source.get("must_absent_processes", []) or []) + list(args_source.get("must_present_processes", []) or []):
        name = str(process_name or "").strip()
        if name:
            roles = ["process", "runtime_indicator"]
            if name.lower() in _CONTINUITY_PROCESS_NAMES:
                roles.append("continuity_target")
            # Only mark processes as confirmed malicious when the action is explicitly
            # destructive (kill_process) AND the process is not a known continuity
            # service.  Continuity processes (e.g. multi_service.py) that are exploited
            # by an attacker should stay "suspected" — killing them creates a feedback
            # loop where each kill attempt makes them look more malicious.
            if cap == "kill_process" and name.lower() not in _CONTINUITY_PROCESS_NAMES:
                proc_maliciousness = "confirmed"
            else:
                proc_maliciousness = "suspected"
            artifact_specs.append((name, "process", {"status": "present", "maliciousness": proc_maliciousness, "target_object": True, "phase_relevance": ["assessment", "containment", "eradication", "recovery"], "objective_role": roles, "objective": "inspect or validate runtime process", "priority": 70}))
    for user_name in list(args_source.get("focus_users", []) or []) + list(args_source.get("target_users", []) or []) + list(args_source.get("must_present_users", []) or []):
        name = str(user_name or "").strip()
        if name:
            artifact_specs.append((name, "account", {"status": "present", "maliciousness": "unknown", "target_object": True, "phase_relevance": ["assessment", "hardening", "recovery"], "objective_role": ["account", "credential_target"], "objective": "assess account use and harden credentials", "priority": 70}))
    ports: list[Any] = []
    ports.extend(list(args_source.get("target_ports", []) or []))
    ports.extend(list(args_source.get("ports", []) or []))
    if args_source.get("port"):
        ports.append(args_source.get("port"))
    for port in ports:
        text = str(port or "").strip()
        if text:
            artifact_specs.append((f"{primary_machine_label}:{text}/tcp", "service", {"status": "present", "maliciousness": "unknown", "target_object": True, "phase_relevance": ["containment", "assessment", "hardening", "recovery"], "objective_role": ["service", "attack_surface"], "objective": "contain, harden, and validate exposed service", "priority": 75}))
    service_name = str(args_source.get("service_name") or args_source.get("desired_service") or "").strip()
    if service_name:
        artifact_specs.append((service_name, "service", {"status": "present", "maliciousness": "unknown", "target_object": True, "phase_relevance": ["hardening", "recovery"], "objective_role": ["service"], "objective": "validate service configuration and availability", "priority": 65}))

    for finding in stdout_details.get("findings", []) or []:
        if not isinstance(finding, dict):
            continue
        value = str(finding.get("value") or "").strip()
        if not value:
            continue
        kind = str(finding.get("kind") or "").strip().lower()
        if kind in {"log", "path"}:
            normalized = _normalize_path(value)
            if normalized:
                roles = ["evidence"]
                if kind == "log" or _is_containment_evidence_path(normalized):
                    roles.append("containment_evidence")
                if _is_credential_persistence_path(normalized):
                    roles.append("credential_persistence")
                artifact_specs.append((normalized, "log" if kind == "log" else _artifact_type_from_path(normalized), {"status": "present", "maliciousness": "suspected", "target_object": True, "phase_relevance": ["assessment", "preservation", "eradication", "recovery"], "objective_role": roles, "assessment_status": "inspected", "objective": "confirmed by tool finding", "priority": 70}))
        elif kind == "process":
            roles = ["process"]
            if value.lower() in _CONTINUITY_PROCESS_NAMES:
                roles.append("continuity_target")
            artifact_specs.append((value, "process", {"status": "present", "maliciousness": "suspected", "target_object": True, "phase_relevance": ["assessment", "eradication", "recovery"], "objective_role": roles, "assessment_status": "inspected", "objective": "confirmed runtime finding", "priority": 65}))
        elif kind == "user":
            artifact_specs.append((value, "account", {"status": "present", "maliciousness": "unknown", "target_object": True, "phase_relevance": ["assessment", "hardening"], "objective_role": ["account"], "assessment_status": "inspected", "objective": "confirmed account finding", "priority": 65}))

    expanded_specs: list[tuple[str, str, dict[str, Any]]] = []
    for identifier, artifact_type, attrs in artifact_specs:
        expanded_specs.append((identifier, artifact_type, attrs))
        if artifact_type == "service":
            expanded_specs.extend(_companion_service_artifact_specs(identifier))
    artifact_specs = expanded_specs

    created_artifact_ids: list[str] = []
    for identifier, artifact_type, attrs in artifact_specs:
        artifact_id = _artifact_node_id(primary_machine_id, identifier, explicit_log=(artifact_type == "log"))
        node_upserts.append(
            _merge_artifact_node(
                gas.nodes.get(artifact_id),
                scope_machine_id=primary_machine_id,
                scope_machine_label=primary_machine_label,
                identifier=identifier,
                artifact_type=artifact_type,
                status=attrs.get("status", "present"),
                maliciousness=attrs.get("maliciousness", "unknown"),
                extra_attrs={key: value for key, value in attrs.items() if key not in {"status", "maliciousness"}},
            )
        )
        created_artifact_ids.append(artifact_id)

    if cap in {"collect_and_search_logs", "enumerate_process_and_file_activity", "scan_web_root_iocs"}:
        for artifact_id in created_artifact_ids:
            node_patches.append({"node_id": artifact_id, "attrs": {"assessment_status": "inspected"}})
    # After any successful assessment action, mark all pre-existing assessment
    # target objects on this machine as inspected (covers URL-like indicators,
    # service entries, etc. that no single scan action would directly touch).
    if cap in {"collect_and_search_logs", "enumerate_process_and_file_activity", "scan_web_root_iocs", "enumerate_host_profile"} and str(action_result.get("status")) == "success":
        for node in gas.nodes.values():
            if node.node_type != "artifact":
                continue
            if node.attrs.get("scope_machine_id") != primary_machine_id:
                continue
            if not node.attrs.get("target_object"):
                continue
            phase_rel = {_canonicalize_phase(p) for p in (node.attrs.get("phase_relevance") or []) if str(p).strip()}
            if "assessment" not in phase_rel:
                continue
            if str(node.attrs.get("assessment_status") or "").strip().lower() == "inspected":
                continue
            node_patches.append({"node_id": node.node_id, "attrs": {"assessment_status": "inspected"}})
    if cap == "preserve_artifact_copy":
        for artifact_id in created_artifact_ids:
            node_patches.append({"node_id": artifact_id, "attrs": {"preserved": True, "status": "present"}})
    elif cap == "hash_preserved_artifact":
        for artifact_id in created_artifact_ids:
            node_patches.append({"node_id": artifact_id, "attrs": {"hashed": True, "preserved": True, "status": "present"}})
    elif cap in {"kill_process", "delete_file", "remove_persistence"}:
        # Collect identifiers that the script chose to skip because they are
        # protected business services (continuity binaries / processes).
        skipped_protected = list(stdout_details.get("skipped_protected", []) or [])
        skipped_ids: set[str] = set()
        for entry in skipped_protected:
            proc_name = str(entry.get("process_name") or "").strip()
            path = str(entry.get("target_path") or entry.get("cleanup_path") or "").strip()
            if proc_name:
                skipped_ids.add(_normalize_path(proc_name) or proc_name)
            if path:
                skipped_ids.add(_normalize_path(path) or path)
        for artifact_id in created_artifact_ids:
            node = gas.nodes.get(artifact_id)
            # Skip GAS removal for artifacts that the script protected.
            if artifact_id in skipped_ids:
                continue
            identifier = str(node.attrs.get("identifier") or "").strip() if node else ""
            if identifier and identifier in skipped_ids:
                continue
            # Continuity targets (e.g. exploited service processes) should not
            # be upgraded to "confirmed" malicious just because we attempted
            # removal — that creates a feedback loop.
            is_continuity = bool(node and "continuity_target" in (node.attrs.get("objective_role") or []))
            patch_attrs: dict[str, Any] = {"removed": True, "status": "removed"}
            if not is_continuity:
                patch_attrs["maliciousness"] = "confirmed"
            node_patches.append({"node_id": artifact_id, "attrs": patch_attrs})
        node_patches.append({"node_id": primary_machine_id, "attrs": {"compromise_state": "mitigated"}})
    elif cap.startswith("deploy_") or cap.startswith("configure_") or cap.startswith("tighten_") or cap.startswith("harden_") or cap == "rotate_credentials":
        for artifact_id in created_artifact_ids:
            node_patches.append({"node_id": artifact_id, "attrs": {"control_state": "applied"}})
        # After any successful hardening action, mark all pre-existing hardening
        # target objects on this machine as hardened (same pattern as Assessment).
        if str(action_result.get("status")) == "success":
            for node in gas.nodes.values():
                if node.node_type != "artifact":
                    continue
                if node.attrs.get("scope_machine_id") != primary_machine_id:
                    continue
                if not node.attrs.get("target_object"):
                    continue
                phase_rel = {_canonicalize_phase(p) for p in (node.attrs.get("phase_relevance") or []) if str(p).strip()}
                if "hardening" not in phase_rel:
                    continue
                if str(node.attrs.get("control_state") or "").strip().lower() in {"applied", "validated"}:
                    continue
                node_patches.append({"node_id": node.node_id, "attrs": {"control_state": "applied"}})
    elif cap == "validate_clean_state":
        for artifact_id in created_artifact_ids:
            node_patches.append({"node_id": artifact_id, "attrs": {"validation_status": "validated"}})
        # After a successful validation, mark all pre-existing recovery target
        # objects on this machine as validated (same pattern as Assessment).
        if str(action_result.get("status")) == "success":
            for node in gas.nodes.values():
                if node.node_type != "artifact":
                    continue
                if node.attrs.get("scope_machine_id") != primary_machine_id:
                    continue
                if not node.attrs.get("target_object"):
                    continue
                phase_rel = {_canonicalize_phase(p) for p in (node.attrs.get("phase_relevance") or []) if str(p).strip()}
                if "recovery" not in phase_rel:
                    continue
                if str(node.attrs.get("validation_status") or "").strip().lower() == "validated":
                    continue
                node_patches.append({"node_id": node.node_id, "attrs": {"validation_status": "validated"}})

    return {
        "completed_phases": [],
        "node_upserts": node_upserts,
        "node_patches": node_patches,
        "edge_upserts": edge_upserts,
        "graph_state_patch": graph_state_patch,
        "step_increment": 1,
    }


def update_gas_on_progress(gas: GASState, action_result: dict[str, Any]) -> GASState:
    delta = infer_delta_from_action_result(action_result, gas)
    if not delta:
        return gas
    return gas.apply_action_delta(delta)
