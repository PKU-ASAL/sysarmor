"""Stage-Specialized Agent Planner: GAS → Structured Response Action.

Orchestrates the STAIR planning loop for a single step:
  GAS → StageRouter → StageAgent → LLM → Structured Response Action

Reuses StageRouter, StageAgentPool, execution_profiles, prompts, and
ExperienceContextProvider without reimplementing their logic (DRY).
"""

from __future__ import annotations

import json
from typing import Any

from stair.core.stage_agents import StageAgentPool
from stair.core.stage_router import StageRouter
from stair.resources.execution_profiles import (
    build_compact_tool_prompt_with_types,
    get_execution_settings,
    get_phase_allowed_capabilities,
)
from stair.resources.prompts import LIVE_ACTION_PROMPT


def plan_one_step(
    gas: Any,
    llm: Any,
    execution_settings: dict[str, Any] | None = None,
    experience_provider: Any = None,
) -> dict[str, Any] | None:
    """Generate one Structured Response Action from the current GAS state.

    Returns a dict with action_id, description, tool_capability, args,
    target_entities — or None if routing fails or the LLM returns no action.
    """
    settings = execution_settings or get_execution_settings()
    route = StageRouter().route(gas)
    if route is None:
        return None
    stage_key = _stage_key(route.stage)
    agent_pool = StageAgentPool.from_execution_settings(settings)
    agent = agent_pool.get(stage_key)
    allowed_caps = get_phase_allowed_capabilities(stage_key, settings.get("supported_capabilities"))
    tool_prompt = build_compact_tool_prompt_with_types(
        settings.get("catalog"), allowed_caps
    )
    scenario_context = gas.render_for_action_planner(stage_key)
    exact_facts = gas.exact_values_summary(stage_key)
    experience_context = _experience_context(experience_provider, gas, stage_key)
    prompt = LIVE_ACTION_PROMPT.format(
        planner_role=agent.role,
        scenario_context=scenario_context,
        phase_name=route.stage,
        phase_def=agent.definition,
        phase_goal=agent.goal,
        phase_constraints=agent.constraints,
        recovery_focus=route.recovery_focus,
        exact_facts=exact_facts,
        experience_context=experience_context,
        stage_memory=_format_memory(agent.working_memory),
        recent_attempt_feedback="(no prior attempts)",
        execution_backend=settings.get("execution_backend", "python_script"),
        security_tool_pool=json.dumps(settings.get("security_tool_pool", [])),
        tool_arg_schemas=tool_prompt,
    )
    response = llm.generate_json("ActionPlanner", prompt, temperature=0.4)
    action = _normalize_action(response.get("action"), stage_key)
    if action is not None:
        action["stage"] = route.stage
        action["recovery_focus"] = route.recovery_focus
    return action


def _stage_key(stage_display: str) -> str:
    """Convert a display stage name (e.g. 'Containment') to the canonical key."""
    return stage_display.strip().lower().replace(" ", "_")


def _experience_context(provider: Any, gas: Any, stage_key: str) -> str:
    """Retrieve experience context, or 'None.' if no provider is configured."""
    if provider is None:
        return "None."
    try:
        return provider.build_prompt_context(
            gas=gas, phase_name=stage_key, incident_type="", attack_type=""
        )
    except Exception:
        return "None."


def _format_memory(memory: list[dict[str, Any]]) -> str:
    """Format stage working memory entries for the prompt."""
    if not memory:
        return "(no prior stage memory)"
    lines = []
    for entry in memory[-4:]:
        cap = entry.get("tool_capability", "unknown")
        status = entry.get("status", "unknown")
        lines.append(f"- [{cap}] status={status}")
    return "\n".join(lines)


def _normalize_action(raw: Any, stage_key: str) -> dict[str, Any] | None:
    """Validate and normalize the LLM-produced action dict."""
    if not isinstance(raw, dict):
        return None
    action = dict(raw)
    action.setdefault("action_id", f"{stage_key}_act_01")
    action.setdefault("description", "")
    action.setdefault("target_entities", [])
    if "args" not in action:
        action["args"] = {}
    return action
