"""Incident proto (protojson) -> GASState adapter.

Bridges sysarmor's Incident (protojson dict) to STAIR's Graph-as-State by
mapping Incident fields onto the scenario-context dict that ``init_gas``
already consumes.  No GAS construction logic is reimplemented (DRY).

Input format: a dict produced by protobuf ``MessageToDict(incident)`` or
equivalent protojson — camelCase field names per the proto3 JSON mapping.
"""

from __future__ import annotations

from typing import Any

from stair.core.gas_state import init_gas

_KIND_TO_ARTIFACT_TYPE: dict[str, str | None] = {
    "process": "process",
    "file": "file",
    "network": "endpoint",
    "socket": "endpoint",
    # A container is a scope, not an artifact: mapping it to "file" leaked
    # container IDs into confirmed_artifact_paths (R10 evidence).
    "container": None,
}


def incident_to_gas(incident: dict[str, Any]) -> Any:
    """Convert a sysarmor Incident (protojson dict) to a :class:`GASState`."""
    ctx = _build_scenario_context(incident)
    topology = _build_topology_context(incident)
    incident_id = str(incident.get("id") or "incident")
    return init_gas(ctx, topology_ctx=topology, incident_id=incident_id)


def _build_scenario_context(incident: dict[str, Any]) -> dict[str, Any]:
    """Map Incident fields to the scenario-context dict expected by init_gas."""
    evidence = incident.get("evidence") or {}
    signals = incident.get("contributingSignals") or []
    target_objects = _extract_target_objects(evidence, signals)
    victim_host, victim_ip = _extract_victim(incident)
    attacker_host, attacker_ip = _extract_attacker(signals)
    if not victim_host:
        victim_host = _victim_container_hint(signals)
    mitre = incident.get("mitre") or []
    summary = incident.get("summary") or ""
    return {
        "threat_summary": _join_text(summary, *(f"MITRE:{m}" for m in mitre)),
        "summary": summary,
        "attack_type": mitre[0] if mitre else incident.get("correlationKey") or "attack",
        "suspected_victim_hostname": victim_host,
        "suspected_victim_ip": victim_ip,
        "suspected_attacker_hostname": attacker_host,
        "suspected_attacker_ip": attacker_ip,
        "observed_target_objects": target_objects,
        "attack_chain_steps": _extract_attack_steps(evidence),
        "confirmed_artifact_paths": _paths_by_type(target_objects, "file"),
        "confirmed_log_paths": [],
        "confirmed_urls_or_routes": _paths_by_type(target_objects, "endpoint"),
        "inferred_dependencies": _inferred_dependencies(),
    }


def _victim_container_hint(signals: list[dict[str, Any]]) -> str:
    """Fall back to a container entity key when no hostname resolves.

    Every CEP signal carries its container entity, so the container ID is
    the most reliable victim locator when labels/conclusion attribution
    fails — without it GAS drops every artifact (no machine to scope to).
    Resolve to the live docker name when possible so downstream target
    resolution (which filters raw hex IDs) can consume it directly.
    """
    for signal in signals:
        for entity in signal.get("entities") or []:
            if str(entity.get("kind") or "").strip().lower() == "container":
                key = str(entity.get("key") or "").strip()
                if not key:
                    continue
                try:
                    from stair.sidecar.entity_index import container_name
                    name = container_name(key)
                    if name:
                        return name
                except Exception:
                    pass
                return key
    return ""


def _inferred_dependencies() -> list[str]:
    """Runtime-inferred business dependency context for the LLM.

    High-frequency stable connections observed from containers are business
    dependencies — the LLM needs this to avoid blocking them in containment.
    """
    try:
        from stair.sidecar.dependency_inference import get_inference
        inference = get_inference()
        lines = []
        for container_key, pairs in inference.snapshot().items():
            stable = [ip for ip, info in pairs.items() if info.get("stable")]
            if stable:
                lines.append(f"container {container_key}: stable business connections to {', '.join(stable)}")
        return lines
    except Exception:
        return []


def _build_topology_context(incident: dict[str, Any]) -> dict[str, Any]:
    """Build topology context with machine info from Incident labels."""
    labels = incident.get("labels") or {}
    host_id = labels.get("host_id") or labels.get("hostId") or ""
    machines: list[dict[str, Any]] = []
    if host_id:
        machines.append({"hostname": host_id, "role": "victim"})
    return {"machines": machines}


def _extract_target_objects(
    evidence: dict[str, Any], signals: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Collect artifact target objects from evidence nodes and signal entities."""
    objects: list[dict[str, Any]] = []
    seen: set[str] = set()
    for node in evidence.get("nodes") or []:
        kind = str(node.get("kind") or "").strip().lower()
        for entity in node.get("entities") or []:
            obj = _entity_to_target_object(entity, kind)
            if obj is not None and obj["identifier"] not in seen:
                objects.append(obj)
                seen.add(obj["identifier"])
    for signal in signals:
        kind = str(signal.get("detectorKind") or "").strip().lower()
        for entity in signal.get("entities") or []:
            obj = _entity_to_target_object(entity, kind)
            if obj is not None and obj["identifier"] not in seen:
                objects.append(obj)
                seen.add(obj["identifier"])
    return objects


def _entity_to_target_object(
    entity: dict[str, Any], fallback_kind: str
) -> dict[str, Any] | None:
    """Map an EntityRef to an observed_target_object entry."""
    kind = str(entity.get("kind") or fallback_kind or "").strip().lower()
    key = str(entity.get("key") or "").strip()
    if not key:
        return None
    # Unknown kinds are skipped rather than defaulted to "file" — a bogus
    # default silently misfiled container IDs as artifact paths (R10).
    artifact_type = _KIND_TO_ARTIFACT_TYPE.get(kind)
    if artifact_type is None:
        return None
    role = str(entity.get("role") or "").strip()
    return {
        "identifier": key,
        "artifact_type": artifact_type,
        "scope_hint": "",
        "priority": 60 if role in {"subject", "target"} else 40,
        "objective_role": [role] if role else [],
    }


def _extract_attack_steps(evidence: dict[str, Any]) -> list[str]:
    """Build attack-chain step descriptions from evidence edges."""
    steps: list[str] = []
    for edge in evidence.get("edges") or []:
        src = edge.get("from") or ""
        dst = edge.get("to") or ""
        kind = edge.get("kind") or "relate"
        steps.append(f"{src} --{kind}--> {dst}")
    return steps


def _extract_victim(incident: dict[str, Any]) -> tuple[str, str]:
    """Identify the suspected victim hostname and IP from labels and conclusions.

    Flink-pipeline Incidents carry no host_id label; conclusion entities are
    hex process stable IDs. Resolve them through the runtime entity index
    (stable_id -> container_id -> docker name) instead of returning a hex ID
    that downstream treats as a hostname. Unknown stays unknown.
    """
    labels = incident.get("labels") or {}
    host = labels.get("host_id") or labels.get("hostId") or ""
    ip = labels.get("host_ip") or labels.get("hostIp") or ""
    if host:
        return host, ip
    entities = incident.get("conclusionEntities") or []
    if not entities:
        return "", ""
    name = _resolve_process_entity(str(entities[0]))
    return name, ""


def _resolve_process_entity(entity_key: str) -> str:
    """Resolve a 'process:<hex stable_id>' conclusion entity to its container name."""
    stable_id = entity_key.removeprefix("process:").strip()
    try:
        from stair.sidecar.entity_index import container_name, get_entity_index
        container_id = get_entity_index().container_of(stable_id)
        return container_name(container_id) if container_id else ""
    except Exception:
        return ""


def _extract_attacker(signals: list[dict[str, Any]]) -> tuple[str, str]:
    """Best-effort identification of the suspected attacker from signal labels."""
    for signal in signals:
        labels = signal.get("labels") or {}
        if labels.get("role") == "attacker" or labels.get("peerRole") == "attacker":
            host = labels.get("peerHostId") or labels.get("peer_host_id") or ""
            ip = labels.get("peerIp") or labels.get("peer_ip") or ""
            return host, ip
    return "", ""


def _paths_by_type(objects: list[dict[str, Any]], artifact_type: str) -> list[str]:
    """Filter target object identifiers by artifact type."""
    return [obj["identifier"] for obj in objects if obj.get("artifact_type") == artifact_type]


def _join_text(*parts: str) -> str:
    return " ".join(p for p in parts if p and p.strip()).strip()
