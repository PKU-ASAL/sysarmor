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

_KIND_TO_ARTIFACT_TYPE: dict[str, str] = {
    "process": "process",
    "file": "file",
    "network": "endpoint",
    "socket": "endpoint",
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
    }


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
    artifact_type = _KIND_TO_ARTIFACT_TYPE.get(kind, "file")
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
    """Identify the suspected victim hostname and IP from labels and conclusions."""
    labels = incident.get("labels") or {}
    host = labels.get("host_id") or labels.get("hostId") or ""
    ip = labels.get("host_ip") or labels.get("hostIp") or ""
    if not host:
        entities = incident.get("conclusionEntities") or []
        host = entities[0] if entities else ""
    return host, ip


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
