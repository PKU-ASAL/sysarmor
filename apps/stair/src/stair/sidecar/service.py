"""STAIR sidecar service.

Holds the current GAS for one active incident, plans Structured Response
Actions (M2), dispatches them to sysarmor's Response Command API (M3),
and runs the closed-loop response cycle: plan → dispatch → GAS update →
experience record (M6).
"""

from __future__ import annotations

from typing import Any

from stair.sidecar.action_mapper import map_action
from stair.sidecar.experience_bridge import ExperienceBridge
from stair.sidecar.gas_updater import update_gas
from stair.sidecar.incident_to_gas import incident_to_gas
from stair.sidecar.incident_consumer import touch_heartbeat
from stair.sidecar.planner_service import plan_one_step


class StairSidecar:
    """Holds the active incident's GAS state, plans and dispatches actions."""

    def __init__(
        self,
        llm: Any = None,
        execution_settings: dict[str, Any] | None = None,
        dispatcher: Any = None,
        experience_bridge: ExperienceBridge | None = None,
        consumer: Any = None,
        experience_provider: Any = None,
    ) -> None:
        self._gas: Any = None
        self._incident_id: str = ""
        self._incident_lineages: set[str] = set()
        self._llm = llm
        self._execution_settings = execution_settings
        self._dispatcher = dispatcher
        self._experience_bridge = experience_bridge
        self._consumer = consumer
        self._experience_provider = experience_provider

    def handle_incident(self, incident: dict[str, Any]) -> Any:
        """Convert an Incident (protojson dict) to GAS and store it as active state."""
        self._gas = incident_to_gas(incident)
        self._incident_id = str(incident.get("id") or "")
        self._incident_lineages = {
            str(x) for x in (incident.get("lineageIds") or []) if x
        }
        return self._gas

    def _same_attack_chain(self, incident: dict[str, Any]) -> bool:
        """True if the incoming Incident belongs to the chain already being handled.

        One multi-step response loop runs 20-40 minutes per Incident; an
        active attack floods dozens of near-duplicate Incidents for the same
        chain (same lineage). Merging them keeps the queue from growing
        faster than it drains (R10: ~50 backlog entries, responses arrived
        20+ minutes after the flags were taken).
        """
        if self._gas is None or not self._incident_lineages:
            return False
        incoming = {str(x) for x in (incident.get("lineageIds") or []) if x}
        if not incoming:
            return False
        return bool(incoming & self._incident_lineages)

    def plan_one_step(self) -> dict[str, Any] | None:
        """Generate one Structured Response Action from the current GAS.

        Requires an LLM backend to be set (via constructor or ``set_llm``).
        """
        if self._gas is None or self._llm is None:
            return None
        return plan_one_step(
            self._gas, self._llm,
            execution_settings=self._execution_settings,
            experience_provider=self._experience_provider,
        )

    def set_llm(self, llm: Any) -> None:
        self._llm = llm

    def set_dispatcher(self, dispatcher: Any) -> None:
        self._dispatcher = dispatcher

    def set_experience_bridge(self, bridge: ExperienceBridge) -> None:
        self._experience_bridge = bridge

    def set_consumer(self, consumer: Any) -> None:
        self._consumer = consumer

    def start_consuming(self, agent_id: str, tenant_id: str = "default") -> None:
        """Start the Kafka consumer. Each Incident triggers handle_incident + run_response_loop."""
        if self._consumer is None:
            return

        def _on_incident(incident: dict[str, Any]) -> None:
            if self._same_attack_chain(incident):
                # Same attack chain as the incident already being handled:
                # merge instead of queueing another 20-40 min loop.
                print(f"[STAIR] merging duplicate Incident {str(incident.get('id'))[:24]} into active chain", flush=True)
                return
            self.handle_incident(incident)
            self.run_response_loop(agent_id, tenant_id=tenant_id)

        self._consumer._callback = _on_incident
        self._consumer.start()

    def stop_consuming(self) -> None:
        if self._consumer is not None:
            self._consumer.stop()

    def plan_and_dispatch(self, agent_id: str, tenant_id: str = "default") -> dict[str, Any] | None:
        """Plan one action and dispatch it to sysarmor. Returns the STAIR action with response_id."""
        action = self.plan_one_step()
        if action is None or self._dispatcher is None:
            return action
        try:
            response_id = self._dispatcher.dispatch_action(action, agent_id, tenant_id)
            action["response_id"] = response_id
        except Exception as exc:
            action["dispatch_error"] = str(exc)
        return action

    def map_action(self, stair_action: dict[str, Any] | None = None) -> dict[str, Any]:
        """Map a STAIR action to sysarmor Command fields (action/capability/args/target/mode)."""
        action = stair_action if stair_action is not None else self.plan_one_step()
        if action is None:
            return {}
        return map_action(action)

    @property
    def gas(self) -> Any:
        """The current GASState, or None if no incident has been handled."""
        return self._gas

    @property
    def incident_id(self) -> str:
        return self._incident_id

    def run_response_loop(
        self,
        agent_id: str,
        tenant_id: str = "default",
        max_steps: int = 10,
    ) -> list[dict[str, Any]]:
        """Run the closed-loop response cycle: plan → dispatch → update GAS → record experience.

        Returns a list of step results, each containing action, ack, and effect_label.
        Stops when GAS has no remaining phases, planning fails, or max_steps reached.
        """
        results: list[dict[str, Any]] = []
        if self._gas is None or self._llm is None:
            return results
        from stair.sidecar.incident_consumer import touch_heartbeat

        for _step in range(max_steps):
            touch_heartbeat()
            remaining = self._gas.phase_status.get("remaining", [])
            if not remaining:
                break
            action = self.plan_one_step()
            if action is None:
                break
            step_result: dict[str, Any] = {"action": action}
            if self._dispatcher is not None:
                try:
                    response_id = self._dispatcher.dispatch_action(action, agent_id, tenant_id)
                    action["response_id"] = response_id
                    ack = self._dispatcher.poll_ack(response_id)
                except Exception as exc:
                    ack = {"accepted": False, "message": str(exc), "executed": False}
            else:
                ack = {"accepted": True, "executed": True, "message": "no dispatcher (dry run)"}
            effect_label = str(ack.get("effect_label") or "")
            step_result["ack"] = ack
            step_result["effect_label"] = effect_label
            self._gas = update_gas(self._gas, action, ack, effect_label)
            if self._experience_bridge is not None:
                try:
                    exp_id = self._experience_bridge.record(
                        self._gas, action, ack, effect_label, self._incident_id,
                    )
                    step_result["experience_id"] = exp_id
                except Exception as exc:
                    step_result["experience_error"] = str(exc)
            results.append(step_result)
            touch_heartbeat()
        return results
