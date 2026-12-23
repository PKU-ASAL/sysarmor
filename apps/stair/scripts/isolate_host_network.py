import ipaddress
from typing import Any, Callable

from common import emit_result, host_exec, llm4pb_host_chain, parse_common_args, q

PLACEHOLDER_ALLOW_SUBNET = "IR-MGMT-SUBNET-PLACEHOLDER"


def _dedupe(values: list[str]) -> list[str]:
    seen: list[str] = []
    for value in values:
        normalized = str(value).strip()
        if normalized and normalized not in seen:
            seen.append(normalized)
    return seen


def normalize_allow_subnets(raw_allow_subnets: Any) -> list[str]:
    if not isinstance(raw_allow_subnets, list):
        raise ValueError("'allow_subnets' must be a JSON array.")

    allow_subnets = _dedupe([str(item).strip() for item in raw_allow_subnets if str(item).strip()])
    if not allow_subnets:
        raise ValueError("'allow_subnets' must not be empty.")

    validated_subnets = []
    for subnet in allow_subnets:
        if subnet == PLACEHOLDER_ALLOW_SUBNET:
            raise ValueError(f"'allow_subnets' contains placeholder value: {PLACEHOLDER_ALLOW_SUBNET}")
        if "/" not in subnet:
            raise ValueError(f"Invalid subnet format (CIDR required): {subnet}")
        try:
            ipaddress.ip_network(subnet, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR subnet: {subnet}") from exc
        validated_subnets.append(subnet)
    return validated_subnets


def normalize_block_ips(raw_block_ips: Any) -> tuple[list[str], list[str]]:
    if not isinstance(raw_block_ips, list):
        return [], []

    accepted: list[str] = []
    rejected: list[str] = []
    for raw_ip in raw_block_ips:
        candidate = str(raw_ip).strip()
        if not candidate:
            continue
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            rejected.append(candidate)
            continue
        if candidate not in accepted:
            accepted.append(candidate)
    return accepted, rejected


def validate_no_attacker_in_allowlist(
    allow_subnets: list[str],
    block_ips: list[str],
) -> tuple[bool, list[str]]:
    """Return (is_clear_policy, warnings) for allowlist/blocklist interactions."""
    warnings: list[str] = []
    for ip_str in block_ips:
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            continue
        for subnet_str in allow_subnets:
            try:
                net = ipaddress.ip_network(subnet_str, strict=False)
            except ValueError:
                continue
            if addr in net:
                warnings.append(
                    f"BLOCKED IP {ip_str} overlaps allowed subnet {subnet_str} — explicit DROP rules will be inserted before ACCEPT rules"
                )
    return len(warnings) == 0, warnings


def find_broad_allowlist_warnings(
    allow_subnets: list[str],
    block_ips: list[str],
) -> list[str]:
    if block_ips:
        return []

    warnings: list[str] = []
    for subnet_str in allow_subnets:
        try:
            net = ipaddress.ip_network(subnet_str, strict=False)
        except ValueError:
            continue
        if (net.version == 4 and net.prefixlen < 32) or (net.version == 6 and net.prefixlen < 128):
            warnings.append(
                f"Allowed subnet {subnet_str} is broader than a single host while no explicit attacker block_ips were provided"
            )
    return warnings


def _resolve_ip(exec_fn: Callable[..., Any], container_name: str, field: str) -> str:
    result = exec_fn(
        f"docker inspect {q(container_name)} --format "
        f"'{{{{range .NetworkSettings.Networks}}}}{{{{.{field}}}}}{{{{end}}}}'"
    )
    return (result.stdout or "").strip()


def apply_isolation_rules_host(
    container_name: str,
    allow_subnets: list[str],
    block_ips: list[str],
    exec_fn: Callable[..., Any],
) -> tuple[bool, dict[str, Any]]:
    """Apply isolation on the HOST netfilter, scoped to the container's IP.

    Victim images carry no iptables and in-container rules are
    attacker-removable, so network isolation belongs on the host DOCKER-USER
    chain. Semantics preserved from the in-container version: explicit
    block_ips DROP before allowlist ACCEPT, ESTABLISHED/RELATED survive,
    both directions isolated, final policy DROP.
    """
    cip = _resolve_ip(exec_fn, container_name, "IPAddress")
    if not cip:
        return False, {"exit_code": None, "stdout": "", "stderr": f"cannot resolve IP for container {container_name}"}
    gateway = _resolve_ip(exec_fn, container_name, "Gateway") or "10.204.0.1"
    out_chain = llm4pb_host_chain(container_name, "ISO", exec_fn)
    in_chain = llm4pb_host_chain(container_name, "ISOIN", exec_fn)

    lines = ["set -eu"]
    lines.extend(
        [
            f"iptables -N {out_chain} 2>/dev/null || true",
            f"iptables -F {out_chain}",
            f"iptables -C DOCKER-USER -s {cip} -j {out_chain} 2>/dev/null || iptables -I DOCKER-USER 1 -s {cip} -j {out_chain}",
            f"iptables -A {out_chain} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            f"iptables -A {out_chain} -d {gateway} -j ACCEPT",
        ]
    )
    for ip in block_ips:
        lines.append(f"iptables -A {out_chain} -d {q(ip)} -j DROP")
    for subnet in allow_subnets:
        lines.append(f"iptables -A {out_chain} -d {q(subnet)} -j ACCEPT")
    lines.append(f"iptables -A {out_chain} -j DROP")
    lines.extend(
        [
            f"iptables -N {in_chain} 2>/dev/null || true",
            f"iptables -F {in_chain}",
            f"iptables -C DOCKER-USER -d {cip} -j {in_chain} 2>/dev/null || iptables -I DOCKER-USER 1 -d {cip} -j {in_chain}",
            f"iptables -A {in_chain} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            f"iptables -A {in_chain} -s {gateway} -j ACCEPT",
        ]
    )
    for ip in block_ips:
        lines.append(f"iptables -A {in_chain} -s {q(ip)} -j DROP")
    for subnet in allow_subnets:
        lines.append(f"iptables -A {in_chain} -s {q(subnet)} -j ACCEPT")
    lines.append(f"iptables -A {in_chain} -j DROP")
    lines.extend(
        [
            f"iptables -S {out_chain}",
            f"iptables -S {in_chain}",
            "iptables -S DOCKER-USER",
        ]
    )

    result = exec_fn("\n".join(lines))
    details = {
        "exit_code": result.returncode,
        "stdout": (result.stdout or "").strip(),
        "stderr": (result.stderr or "").strip(),
        "container_ip": cip,
        "out_chain": out_chain,
        "in_chain": in_chain,
    }
    return result.returncode == 0, details


def execute_isolation(
    container_name: str,
    args: dict[str, Any],
    exec_fn: Callable[..., Any] = host_exec,
) -> tuple[str, dict[str, Any]]:
    diagnostics: dict[str, Any] = {"requested_args": args}
    try:
        allow_subnets = normalize_allow_subnets(args.get("allow_subnets", []))
    except ValueError as exc:
        return "failed", {
            "applied_backend": None,
            "allow_subnets": [],
            "verification_output": "",
            "diagnostics": {**diagnostics, "error": str(exc)},
        }

    block_ips, rejected_block_ips = normalize_block_ips(args.get("block_ips", []))
    if rejected_block_ips:
        diagnostics["rejected_block_ips"] = rejected_block_ips
    if block_ips:
        is_safe, warnings = validate_no_attacker_in_allowlist(allow_subnets, block_ips)
        diagnostics["attacker_validation"] = {"is_safe": is_safe, "warnings": warnings}
        if not is_safe:
            diagnostics["attacker_overlap_note"] = (
                "block_ips overlap allow_subnets; explicit DROP rules will be inserted before ACCEPT rules"
            )
    broad_allowlist_warnings = find_broad_allowlist_warnings(allow_subnets, block_ips)
    if broad_allowlist_warnings:
        diagnostics["allowlist_scope_warnings"] = broad_allowlist_warnings

    success, apply_details = apply_isolation_rules_host(container_name, allow_subnets, block_ips, exec_fn)
    diagnostics["apply_details"] = apply_details
    if not success:
        return "failed", {
            "applied_backend": "host-iptables",
            "allow_subnets": allow_subnets,
            "verification_output": apply_details.get("stdout", ""),
            "diagnostics": diagnostics,
        }

    return "success", {
        "applied_backend": "host-iptables",
        "allow_subnets": allow_subnets,
        "verification_output": apply_details.get("stdout", ""),
        "diagnostics": diagnostics,
        "applied_controls": [
            {
                "control": "network_isolation",
                "backend": "host-iptables",
                "allow_subnets": allow_subnets,
                "block_ips": block_ips,
            }
        ],
        "disabled_controls": [],
        "validated_controls": [
            {
                "control": "network_isolation",
                "backend": "host-iptables",
                "allow_subnets": allow_subnets,
                "block_ips": block_ips,
                "validation": "firewall_rules_applied",
            }
        ],
        "overbroad_controls": [
            {"control": "network_isolation", "warning": warning}
            for warning in broad_allowlist_warnings
        ],
        "failed_controls": [],
        "control_effectiveness_tests": [],
    }


if __name__ == "__main__":
    container_name, args = parse_common_args("isolate_host_network")
    status, details = execute_isolation(container_name, args)
    raise SystemExit(
        emit_result(
            "isolate_host_network",
            container_name,
            status,
            details,
        )
    )
