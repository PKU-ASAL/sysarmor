from __future__ import annotations

from typing import Any


SERVICE_STATE_PROFILES: dict[str, dict[str, list[str]]] = {
    "21/tcp": {
        "processes": ["ftp_server.py"],
        "validation_endpoints": [],
        "evidence_logs": ["/srv/ftp/logs/ftpclean.log"],
        "replay_validation": [],
    },
    "22/tcp": {
        "processes": ["sshd"],
        "validation_endpoints": [],
        "evidence_logs": [],
        "replay_validation": [],
    },
    "25/tcp": {
        "processes": ["fake-smtp-relay.py"],
        "validation_endpoints": [],
        "evidence_logs": ["/tmp/smtp_capture.log"],
        "replay_validation": [],
    },
    "80/tcp": {
        "processes": ["apache2"],
        "validation_endpoints": ["http://127.0.0.1/"],
        "evidence_logs": ["/var/log/apache2/access.log"],
        "replay_validation": ["http://127.0.0.1/"],
    },
    "443/tcp": {
        "processes": ["apache2"],
        "validation_endpoints": ["https://127.0.0.1/"],
        "evidence_logs": ["/var/log/apache2/access.log"],
        "replay_validation": ["https://127.0.0.1/"],
    },
    "587/tcp": {
        "processes": ["fake-smtp-relay.py"],
        "validation_endpoints": [],
        "evidence_logs": ["/tmp/smtp_capture.log"],
        "replay_validation": [],
    },
    "8000/tcp": {
        "processes": ["apache2"],
        "validation_endpoints": ["http://127.0.0.1:8000/"],
        "evidence_logs": ["/var/log/apache2/access.log"],
        "replay_validation": ["http://127.0.0.1:8000/"],
    },
    "8080/tcp": {
        "processes": ["apache2"],
        "validation_endpoints": ["http://127.0.0.1:8080/"],
        "evidence_logs": ["/var/log/apache2/access.log"],
        "replay_validation": ["http://127.0.0.1:8080/"],
    },
    "9200/tcp": {
        "processes": ["multi_service.py"],
        "validation_endpoints": ["http://127.0.0.1:9200/"],
        "evidence_logs": [],
        "replay_validation": ["http://127.0.0.1:9200/_nodes"],
    },
}


def build_service_companion_specs(port_key: str) -> list[tuple[str, str, dict[str, Any]]]:
    profile = SERVICE_STATE_PROFILES.get(str(port_key or "").strip().lower())
    if not profile:
        return []
    specs: list[tuple[str, str, dict[str, Any]]] = []
    for process_name in profile.get("processes", []):
        specs.append(
            (
                process_name,
                "process",
                {
                    "status": "present",
                    "maliciousness": "unknown",
                    "target_object": True,
                    "phase_relevance": ["assessment", "hardening", "recovery"],
                    "objective_role": ["process", "service", "continuity_target"],
                    "objective": "keep critical service process available while hardening and recovering",
                    "priority": 74,
                },
            )
        )
    for endpoint in profile.get("validation_endpoints", []):
        specs.append(
            (
                endpoint,
                "endpoint",
                {
                    "status": "present",
                    "maliciousness": "unknown",
                    "target_object": True,
                    "phase_relevance": ["assessment", "hardening", "recovery"],
                    "objective_role": ["endpoint", "service_validation", "continuity_target"],
                    "objective": "validate local service availability",
                    "priority": 72,
                },
            )
        )
    for path in profile.get("evidence_logs", []):
        specs.append(
            (
                path,
                "log",
                {
                    "status": "present",
                    "maliciousness": "unknown",
                    "target_object": True,
                    "phase_relevance": ["containment", "assessment", "preservation"],
                    "objective_role": ["evidence", "log_evidence", "containment_evidence"],
                    "objective": "monitor whether attack activity is still occurring",
                    "priority": 78,
                },
            )
        )
    for endpoint in profile.get("replay_validation", []):
        specs.append(
            (
                endpoint,
                "endpoint",
                {
                    "status": "present",
                    "maliciousness": "unknown",
                    "target_object": True,
                    "phase_relevance": ["hardening", "recovery"],
                    "objective_role": ["endpoint", "service_validation", "replay_validation"],
                    "objective": "validate replay attempts are blocked while service stays available",
                    "priority": 70,
                },
            )
        )
    return specs
