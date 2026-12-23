"""Explicit six-agent pool for stage-specialized response planning."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

try:
    from ..resources.execution_profiles import get_phase_allowed_capabilities
    from ..resources.phase_defs import get_phase_definitions
    from .models import Phase
    from .stage_router import normalize_stage
except ImportError:
    from resources.execution_profiles import get_phase_allowed_capabilities
    from resources.phase_defs import get_phase_definitions
    from core.models import Phase
    from core.stage_router import normalize_stage


@dataclass
class StageAgent:
    """A stage identity with its own instructions, tools, and working memory.

    Agents can share one LLM backend.  Agent identity is a planning boundary,
    not a requirement to load six independent model processes.
    """

    stage: str
    role: str
    definition: str
    goal: str
    constraints: str
    allowed_capabilities: tuple[str, ...]
    working_memory: list[dict[str, Any]] = field(default_factory=list)

    def remember(self, item: dict[str, Any], limit: int = 8) -> None:
        self.working_memory.append(dict(item))
        if len(self.working_memory) > limit:
            del self.working_memory[:-limit]


class StageAgentPool:
    def __init__(self, agents: list[StageAgent]):
        self._agents = {normalize_stage(agent.stage): agent for agent in agents}

    @classmethod
    def from_execution_settings(cls, settings: dict[str, Any]) -> "StageAgentPool":
        definitions = get_phase_definitions(settings.get("lab_profile", "sysfield_docker_v1"))
        supported = list(settings.get("supported_capabilities", []))
        agents: list[StageAgent] = []
        for phase in Phase:
            spec = definitions[phase]
            stage = phase.value
            agents.append(
                StageAgent(
                    stage=stage,
                    role=f"{stage}ResponseAgent",
                    definition=str(spec.get("definition", "")),
                    goal=str(spec.get("goal", "")),
                    constraints=str(spec.get("constraints", "")),
                    allowed_capabilities=tuple(get_phase_allowed_capabilities(stage, supported)),
                )
            )
        return cls(agents)

    def get(self, stage: str) -> StageAgent:
        key = normalize_stage(stage)
        if key not in self._agents:
            raise KeyError(f"No stage agent registered for {stage!r}")
        return self._agents[key]

    def describe(self) -> list[dict[str, object]]:
        return [
            {
                "stage": agent.stage,
                "role": agent.role,
                "allowed_capabilities": list(agent.allowed_capabilities),
            }
            for agent in self._agents.values()
        ]

