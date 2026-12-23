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
        recent_attempt_feedback=_sla_feedback(gas) or "(no prior attempts)",
        execution_backend=settings.get("execution_backend", "python_script"),
        security_tool_pool=json.dumps(settings.get("security_tool_pool", [])),
        tool_arg_schemas=tool_prompt,
    )
    response = llm.generate_json("ActionPlanner", prompt, temperature=0.4)
    action = _normalize_action(response.get("action"), stage_key)
    if action is not None:
        action["stage"] = route.stage
        action["recovery_focus"] = route.recovery_focus
        _replace_hex_target_ids(action, gas)
        _fill_block_ips(action, gas)
        _fill_artifact_paths(action, gas)
    return action


def _sla_feedback(gas: Any) -> str | None:
    """Construct SLA alert text when business availability has degraded.

    This is the self-healing feedback loop: the probe monitors the victim
    service, and when enforcement actions cause outages, this feedback
    appears in the LLM prompt to trigger rollback or narrowing.
    """
    try:
        from stair.sidecar.sla_probe import get_sla_probe
        probe = get_sla_probe()
        state = probe.get_state()
        if not state.get("alert"):
            return None
        last_enforcement = _last_enforcement_from_gas(gas)
        return (
            f"SLA ALERT: Business availability dropped to "
            f"{state['availability']:.0%} ({state['consecutive_failures']} consecutive "
            f"failures, last success: {state['last_ok']}). "
            f"This degradation began after enforcement action: "
            f"{last_enforcement}. "
            f"RECOMMENDED: Immediately narrow or remove the harmful enforcement "
            f"(remove_persistence or narrow block scope) to restore business "
            f"availability. Do NOT deploy additional enforcement until the "
            f"service recovers."
        )
    except Exception:
        return None


def _last_enforcement_from_gas(gas: Any) -> str:
    """Find the most recent enforcement action from GAS state."""
    try:
        graph_state = getattr(gas, "graph_state", {}) or {}
        for key in ("last_enforcement", "active_enforcement", "recent_controls"):
            val = graph_state.get(key)
            if val:
                return str(val)
        # Fallback: describe the phase
        return f"{gas.current_phase} phase action"
    except Exception:
        return "recent enforcement"


# capability -> the path-list arg key its executor script reads.
_ARTIFACT_PATH_CAPABILITIES: dict[str, str] = {
    "kill_process": "artifact_paths",
    "delete_file": "target_paths",
    "remove_persistence": "target_paths",
    "tighten_file_permissions": "target_paths",
    "preserve_artifact_copy": "artifact_paths",
}


def _fill_artifact_paths(action: dict[str, Any], gas: Any) -> None:
    """Attach file artifact paths to file-centric response actions.

    The agent's kill executor supports an artifact tripwire mode: processes
    that execute, write, read, or chmod these paths are SIGKILLed on touch.
    That separates attacker processes from legitimate shells precisely —
    the LLM's binary-name echoes (sh/php) kill every cron and admin shell.
    The same GAS file inventory feeds the removal actions (delete_file /
    remove_persistence / tighten_file_permissions), whose LLM-provided path
    lists are routinely empty or hex garbage (R11: 8 preserve + 16 remove
    mostly exec=False on empty paths while the real webshell paths sat in
    the Incident evidence).
    """
    capability = str(action.get("tool_capability") or "")
    if capability not in _ARTIFACT_PATH_CAPABILITIES:
        return
    args = action.get("args") or {}
    if args.get("artifact_paths"):
        return
    paths: list[str] = []
    gas_debug = []
    try:
        for node in (getattr(gas, "nodes", {}) or {}).values():
            if getattr(node, "node_type", "") != "artifact":
                continue
            attrs = getattr(node, "attrs", {}) or {}
            if attrs.get("artifact_type") != "file":
                continue
            ident = str(attrs.get("identifier") or "")
            gas_debug.append(f"{attrs.get('status')}:{ident}")
            if ident.startswith("/") and ident not in paths:
                paths.append(ident)
    except Exception as fill_exc:
        print(f"[DEBUG] _fill_artifact_paths: exception={fill_exc!r}", flush=True)
        return
    if not paths:
        print(f"[DEBUG] _fill_artifact_paths: no file artifacts in GAS (nodes={gas_debug[:6]})", flush=True)
    if paths:
        # Removal capabilities name the list differently than kill_process;
        # fill whichever key the executor reads.
        key = _ARTIFACT_PATH_CAPABILITIES[capability]
        merged = list(dict.fromkeys(list(args.get(key) or []) + paths[:8]))
        args[key] = merged
        action["args"] = args
        print(f"[DEBUG] _fill_artifact_paths: filled {key}={merged[:8]}", flush=True)


_BLOCK_CAPABILITIES = {"isolate_host_network", "deploy_host_firewall_policy"}


def _fill_block_ips(action: dict[str, Any], gas: Any) -> None:
    """Ensure block-class actions carry block_ips, excluding inferred business dependencies.

    The agent's network policy builder rejects an empty block_ips list,
    making the LLM-planned isolation a fail-closed dud. The fallback IPs
    come from GAS pivot artifacts (observed attack endpoints) filtered by
    the runtime dependency inference — stable high-frequency connections
    are business dependencies and must never appear in a block list.
    """
    capability = str(action.get("tool_capability") or "")
    if capability not in _BLOCK_CAPABILITIES:
        return
    args = action.get("args") or {}
    if args.get("block_ips"):
        return
    inference = _get_inference_safe()
    pivot_ips = _gas_pivot_ips(gas)
    stable = set()
    if inference:
        for container_id in _gas_container_ids(gas):
            stable.update(inference.stable_ips(container_id))
    filtered = [ip for ip in pivot_ips if ip not in stable]
    if not filtered and pivot_ips:
        # All pivot targets are stable business connections — don't block any.
        print(f"[DEBUG] _fill_block_ips: all pivot targets are stable deps, skip block", flush=True)
        return
    ips = filtered if filtered else pivot_ips
    if not ips:
        print(f"[DEBUG] _fill_block_ips: no pivot IPs and no fallback, skip", flush=True)
        return
    args["block_ips"] = ips
    action["args"] = args
    print(f"[DEBUG] _fill_block_ips: filled block_ips={ips} (stable excluded: {sorted(stable)})", flush=True)


def _gas_container_ids(gas: Any) -> list[str]:
    """Extract observed container IDs from GAS node attrs."""
    ids: list[str] = []
    try:
        for node in (getattr(gas, "nodes", {}) or {}).values():
            attrs = getattr(node, "attrs", {}) or {}
            cid = str(attrs.get("container_id") or "")
            if cid and cid not in ids:
                ids.append(cid)
    except Exception:
        pass
    return ids


def _get_inference_safe():
    """Get the dependency inference singleton, tolerating import failure."""
    try:
        from stair.sidecar.dependency_inference import get_inference
        return get_inference()
    except Exception:
        return None


def _gas_pivot_ips(gas: Any) -> list[str]:
    """Extract pivot target IPs from endpoint artifacts (NODE->10.204.0.70)."""
    import re
    ips: list[str] = []
    try:
        for node in (getattr(gas, "nodes", {}) or {}).values():
            if getattr(node, "node_type", "") != "artifact":
                continue
            attrs = getattr(node, "attrs", {}) or {}
            if attrs.get("artifact_type") != "endpoint":
                continue
            ident = str(attrs.get("identifier") or "")
            for m in re.finditer(r"\b(10\.204\.0\.\d{1,3})\b", ident):
                if m.group(1) not in ips:
                    ips.append(m.group(1))
    except Exception:
        pass
    return ips


def _replace_hex_target_ids(action: dict[str, Any], gas: Any) -> None:
    """Replace hex entity IDs in target_entities with GAS machine hostnames,
    and sanitize the target list: file paths move to args.artifact_paths,
    non-container entities are dropped so the fail-closed scope resolver
    always receives a valid container target.
    """
    entities = action.get("target_entities") or []
    if not entities or gas is None:
        return
    hostnames = _gas_victim_hostnames(gas)
    if not hostnames:
        import sys
        print(f"[DEBUG] _replace_hex_target_ids: no hostnames from GAS, nodes={list((getattr(gas, 'nodes', {}) or {}).keys())[:5]}", flush=True)
        return
    import sys
    print(f"[DEBUG] _replace_hex_target_ids: hostnames={hostnames}, entities={entities[:3]}", flush=True)
    import re
    hex_pattern = re.compile(r'^[0-9a-f]{12,64}$')
    changed = False
    valid_entities = []
    file_paths = []
    for entity in entities:
        if isinstance(entity, str):
            if hex_pattern.match(entity) and entity not in hostnames:
                valid_entities.append({"type": "hostname", "value": hostnames[0], "role": "victim"})
                changed = True
            elif entity.startswith("/"):
                file_paths.append(entity)
                changed = True
            else:
                valid_entities.append(entity)
        elif isinstance(entity, dict):
            value = str(entity.get("value", ""))
            if hex_pattern.match(value) and value not in hostnames:
                entity["value"] = hostnames[0]
                entity["type"] = "hostname"
                changed = True
            if entity.get("type") in ("hostname", "container") or not str(entity.get("value", "")).startswith("/"):
                valid_entities.append(entity)
            else:
                file_paths.append(str(entity.get("value", "")))
                changed = True
    # File paths found in target_entities move to args.artifact_paths
    # where the agent's artifact tripwire (D30) can match them.
    if file_paths:
        args = action.get("args") or {}
        existing = [str(p) for p in (args.get("artifact_paths") or [])]
        merged = list(dict.fromkeys(existing + file_paths))
        args["artifact_paths"] = merged
        action["args"] = args
        print(f"[DEBUG] _replace_hex_target_ids: moved file paths {file_paths} from target to artifact_paths", flush=True)
    # Ensure at least one valid container target remains
    if not valid_entities:
        valid_entities = [{"type": "hostname", "value": hostnames[0], "role": "victim"}]
        changed = True
    if changed or len(valid_entities) != len(entities):
        action["target_entities"] = valid_entities

    args = action.get("args") or {}
    process_names = args.get("process_names")
    if isinstance(process_names, list):
        procs = _gas_process_identifiers(gas)
        fixed = []
        for name in process_names:
            raw = str(name).strip().removeprefix("process:")
            if hex_pattern.match(raw) and procs:
                print(f"[DEBUG] _replace_hex_target_ids: hex process_name {name} -> {procs}", flush=True)
                fixed.extend(p for p in procs if p not in fixed)
            elif name not in fixed:
                fixed.append(name)
        if fixed and fixed != process_names:
            args["process_names"] = fixed
            action["args"] = args

    _sanitize_path_args(action)


def _sanitize_path_args(action: dict[str, Any]) -> None:
    """Drop non-path entries (hex process/container IDs) from path-list args.

    R9 evidence: cleanup_paths carried a 64-hex container ID and
    target_paths carried the same — the agent then tried to 'delete' a
    container ID as a file. Filesystem paths must start with '/'.
    """
    args = action.get("args") or {}
    for key in ("artifact_paths", "cleanup_paths", "target_paths", "focus_paths"):
        paths = args.get(key)
        if not isinstance(paths, list):
            continue
        real = [p for p in paths if isinstance(p, str) and p.startswith("/")]
        dropped = [p for p in paths if not (isinstance(p, str) and p.startswith("/"))]
        if dropped:
            print(f"[DEBUG] _sanitize_path_args: dropped non-path entries in {key}: {dropped}", flush=True)
            args[key] = real
            action["args"] = args


def _gas_process_identifiers(gas: Any) -> list[str]:
    """Executable paths of process artifacts observed in the incident.

    Fallback to the lab web RCE fingerprint (sh/php CLI) when the Incident
    carries no process names — hex entity IDs and file names in
    process_names never match argv[0], making kill policies semantic duds.
    """
    paths: list[str] = []
    try:
        for node in (getattr(gas, "nodes", {}) or {}).values():
            if getattr(node, "node_type", "") != "artifact":
                continue
            attrs = getattr(node, "attrs", {}) or {}
            if attrs.get("artifact_type") != "process":
                continue
            ident = str(attrs.get("identifier") or "")
            if ident.startswith("process:"):
                ident = ident[len("process:"):]
            if ident and "/" in ident and ident not in paths:
                paths.append(ident)
    except Exception:
        pass
    return paths or ["/bin/sh", "/usr/local/bin/php"]


def _complete_hostnames(hostnames: list[str]) -> list[str]:
    """Complete partial hostnames to live docker container names.

    Sentinel host_id omits the "lab" segment (sysbox-l3-… vs sysbox-lab-…),
    while the agent resolver only accepts exact names or name prefixes.
    """
    import subprocess
    try:
        names = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True, text=True, timeout=10,
        ).stdout.split()
    except Exception:
        return hostnames
    completed = []
    for h in hostnames:
        if h in names:
            completed.append(h)
            continue
        rest = h[len("sysbox-"):] if h.startswith("sysbox-") else ""
        match = next((n for n in names if rest and n.endswith(rest)), None)
        completed.append(match or h)
    return completed


def _gas_victim_hostnames(gas: Any) -> list[str]:
    """Extract victim machine hostnames from GAS state, filtering hex IDs.

    Flink-pipeline Incidents may use hex entity IDs as machine hostnames
    (no labels.host_id). This filter removes hex IDs and falls back to
    extracting hostnames from contributing_signals labels.
    """
    import re
    hex_pattern = re.compile(r'^[0-9a-f]{12,64}$')
    hostnames = []
    try:
        for node in (getattr(gas, "nodes", {}) or {}).values():
            if getattr(node, "node_type", "") == "machine":
                attrs = getattr(node, "attrs", {}) or {}
                role = str(attrs.get("role", ""))
                if role != "attacker":
                    hostname = str(attrs.get("hostname") or attrs.get("ip") or "")
                    if hostname and hostname not in hostnames:
                        hostnames.append(hostname)
    except Exception:
        pass

    # Filter out hex IDs (not valid container names)
    clean = [h for h in hostnames if not hex_pattern.match(h)]
    if clean:
        return _complete_hostnames(clean)

    # All hostnames are hex IDs — try graph_state for real hostname
    try:
        gs = getattr(gas, "graph_state", {}) or {}
        for key in ("observed_machines", "topology_machines", "machine_map"):
            for entry in (gs.get(key) or [] if isinstance(gs.get(key), list) else []):
                if isinstance(entry, dict):
                    h = str(entry.get("hostname") or entry.get("name") or "")
                    if h and not hex_pattern.match(h):
                        return _complete_hostnames([h])
    except Exception:
        pass

    # No resolvable hostname — return empty rather than guessing a wrong
    # container (R9 postmortem: a hardcoded fallback made every action
    # target the web container even when the attack was elsewhere).
    return []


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
