"""STAIR sidecar service.

Holds the current GAS for one active incident and orchestrates the
Stage-Specialized Agent Planner to produce Structured Response Actions.
The Incident subscription backend (OpenSearch/Kafka) is wired in a later
phase; M1+M2 expose ``handle_incident`` and ``plan_one_step``.
"""

from __future__ import annotations

from typing import Any

from stair.sidecar.incident_to_gas import incident_to_gas
from stair.sidecar.planner_service import plan_one_step


class StairSidecar:
    """Holds the active incident's GAS state and plans response actions."""

    def __init__(self, llm: Any = None, execution_settings: dict[str, Any] | None = None) -> None:
        self._gas: Any = None
        self._incident_id: str = ""
        self._llm = llm
        self._execution_settings = execution_settings

    def handle_incident(self, incident: dict[str, Any]) -> Any:
        """Convert an Incident (protojson dict) to GAS and store it as active state."""
        self._gas = incident_to_gas(incident)
        self._incident_id = str(incident.get("id") or "")
        return self._gas

    def plan_one_step(self) -> dict[str, Any] | None:
        """Generate one Structured Response Action from the current GAS.

        Requires an LLM backend to be set (via constructor or ``set_llm``).
        """
        if self._gas is None or self._llm is None:
            return None
        return plan_one_step(
            self._gas, self._llm,
            execution_settings=self._execution_settings,
        )

    def set_llm(self, llm: Any) -> None:
        self._llm = llm

    @property
    def gas(self) -> Any:
        """The current GASState, or None if no incident has been handled."""
        return self._gas

    @property
    def incident_id(self) -> str:
        return self._incident_id
