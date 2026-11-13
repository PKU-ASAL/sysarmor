"""STAIR sidecar service skeleton.

Holds the current GAS for one active incident, ready for the
Stage-Specialized Agent Planner (Phase 2).  The Incident subscription
backend (OpenSearch/Kafka) is wired in Phase 2; M1 exposes only the
``handle_incident`` entry point so the Incident->GAS seam can be verified.
"""

from __future__ import annotations

from typing import Any

from stair.sidecar.incident_to_gas import incident_to_gas


class StairSidecar:
    """Holds the active incident's GAS state for downstream planning."""

    def __init__(self) -> None:
        self._gas: Any = None
        self._incident_id: str = ""

    def handle_incident(self, incident: dict[str, Any]) -> Any:
        """Convert an Incident (protojson dict) to GAS and store it as active state."""
        self._gas = incident_to_gas(incident)
        self._incident_id = str(incident.get("id") or "")
        return self._gas

    @property
    def gas(self) -> Any:
        """The current GASState, or None if no incident has been handled."""
        return self._gas

    @property
    def incident_id(self) -> str:
        return self._incident_id
