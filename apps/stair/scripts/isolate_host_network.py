import ipaddress
from typing import Any, Callable

from common import docker_exec, emit_result, parse_common_args


PLACEHOLDER_ALLOW_SUBNET = "IR-MGMT-SUBNET-PLACEHOLDER"
BACKEND_CANDIDATES = ("iptables", "iptables-nft", "nft")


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


def detect_backend(
    container_name: str,
    docker_exec_fn: Callable[..., Any],
) -> tuple[str | None, list[dict[str, Any]]]:
    diagnostics: list[dict[str, Any]] = []
    for backend in BACKEND_CANDIDATES:
        result = docker_exec_fn(
            container_name,
            f"set -eu\ncommand -v {backend} >/dev/null 2>&1",
        )
        diagnostics.append(
            {
                "backend": backend,
                "exit_code": result.returncode,
                "stdout": (result.stdout or "").strip(),
                "stderr": (result.stderr or "").strip(),
            }
        )
        if result.returncode == 0:
            return backend, diagnostics
    return None, diagnostics


def apply_isolation_rules(
    container_name: str,
    backend: str,
    allow_subnets: list[str],
    docker_exec_fn: Callable[..., Any],
    block_ips: list[str] | None = None,
) -> tuple[bool, dict[str, Any]]:
    if block_ips is None:
        block_ips = []
    allow_networks = [ipaddress.ip_network(subnet, strict=False) for subnet in allow_subnets]
    ipv4_subnets = [str(net) for net in allow_networks if net.version == 4]
    ipv6_subnets = [str(net) for net in allow_networks if net.version == 6]
    ipv4_block = [ip for ip in block_ips if ipaddress.ip_address(ip).version == 4]
    ipv6_block = [ip for ip in block_ips if ipaddress.ip_address(ip).version == 6]

    if backend in {"iptables", "iptables-nft"}:
        command_lines = [
            "set -eu",
            # OUTPUT chain — block outbound
            "CHAIN=LLM4PB_ISOLATE_OUT",
            f"{backend} -N \"$CHAIN\" 2>/dev/null || true",
            f"{backend} -F \"$CHAIN\"",
            f"{backend} -C OUTPUT -j \"$CHAIN\" 2>/dev/null || {backend} -I OUTPUT 1 -j \"$CHAIN\"",
            f"{backend} -A \"$CHAIN\" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            f"{backend} -A \"$CHAIN\" -o lo -j ACCEPT",
        ]
        for ip in ipv4_block:
            command_lines.append(f"{backend} -A \"$CHAIN\" -d {ip} -j DROP")
        for subnet in ipv4_subnets:
            command_lines.append(f"{backend} -A \"$CHAIN\" -d {subnet} -j ACCEPT")
        command_lines.extend(
            [
                f"{backend} -A \"$CHAIN\" -j DROP",
                f"{backend} -S \"$CHAIN\"",
                f"{backend} -S OUTPUT",
            ]
        )
        # INPUT chain — block inbound (critical for stopping reattacks)
        command_lines.extend(
            [
                "IN_CHAIN=LLM4PB_ISOLATE_IN",
                f"{backend} -N \"$IN_CHAIN\" 2>/dev/null || true",
                f"{backend} -F \"$IN_CHAIN\"",
                f"{backend} -C INPUT -j \"$IN_CHAIN\" 2>/dev/null || {backend} -I INPUT 1 -j \"$IN_CHAIN\"",
                f"{backend} -A \"$IN_CHAIN\" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                f"{backend} -A \"$IN_CHAIN\" -i lo -j ACCEPT",
            ]
        )
        for ip in ipv4_block:
            command_lines.append(f"{backend} -A \"$IN_CHAIN\" -s {ip} -j DROP")
        for subnet in ipv4_subnets:
            command_lines.append(f"{backend} -A \"$IN_CHAIN\" -s {subnet} -j ACCEPT")
        command_lines.extend(
            [
                f"{backend} -A \"$IN_CHAIN\" -j DROP",
                f"{backend} -S \"$IN_CHAIN\"",
                f"{backend} -S INPUT",
            ]
        )
        if ipv6_subnets or ipv6_block:
            ip6_backend = "ip6tables" if backend == "iptables" else "ip6tables-nft"
            command_lines.extend(
                [
                    "CHAIN6=LLM4PB_ISOLATE6_OUT",
                    f"{ip6_backend} -N \"$CHAIN6\" 2>/dev/null || true",
                    f"{ip6_backend} -F \"$CHAIN6\"",
                    f"{ip6_backend} -C OUTPUT -j \"$CHAIN6\" 2>/dev/null || {ip6_backend} -I OUTPUT 1 -j \"$CHAIN6\"",
                    f"{ip6_backend} -A \"$CHAIN6\" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                    f"{ip6_backend} -A \"$CHAIN6\" -o lo -j ACCEPT",
                ]
            )
            for ip in ipv6_block:
                command_lines.append(f"{ip6_backend} -A \"$CHAIN6\" -d {ip} -j DROP")
            for subnet in ipv6_subnets:
                command_lines.append(f"{ip6_backend} -A \"$CHAIN6\" -d {subnet} -j ACCEPT")
            command_lines.extend(
                [
                    f"{ip6_backend} -A \"$CHAIN6\" -j DROP",
                    f"{ip6_backend} -S \"$CHAIN6\"",
                    f"{ip6_backend} -S OUTPUT",
                    "IN_CHAIN6=LLM4PB_ISOLATE6_IN",
                    f"{ip6_backend} -N \"$IN_CHAIN6\" 2>/dev/null || true",
                    f"{ip6_backend} -F \"$IN_CHAIN6\"",
                    f"{ip6_backend} -C INPUT -j \"$IN_CHAIN6\" 2>/dev/null || {ip6_backend} -I INPUT 1 -j \"$IN_CHAIN6\"",
                    f"{ip6_backend} -A \"$IN_CHAIN6\" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                    f"{ip6_backend} -A \"$IN_CHAIN6\" -i lo -j ACCEPT",
                ]
            )
            for ip in ipv6_block:
                command_lines.append(f"{ip6_backend} -A \"$IN_CHAIN6\" -s {ip} -j DROP")
            for subnet in ipv6_subnets:
                command_lines.append(f"{ip6_backend} -A \"$IN_CHAIN6\" -s {subnet} -j ACCEPT")
            command_lines.extend(
                [
                    f"{ip6_backend} -A \"$IN_CHAIN6\" -j DROP",
                    f"{ip6_backend} -S \"$IN_CHAIN6\"",
                    f"{ip6_backend} -S INPUT",
                ]
            )
        result = docker_exec_fn(container_name, "\n".join(command_lines))
    elif backend == "nft":
        ipv4_subnets = [subnet for subnet in allow_subnets if ipaddress.ip_network(subnet, strict=False).version == 4]
        ipv6_subnets = [subnet for subnet in allow_subnets if ipaddress.ip_network(subnet, strict=False).version == 6]
        ipv4_block = [ip for ip in block_ips if ipaddress.ip_address(ip).version == 4]
        ipv6_block = [ip for ip in block_ips if ipaddress.ip_address(ip).version == 6]

        command_lines = [
            "set -eu",
            "nft list table inet llm4playbook >/dev/null 2>&1 || nft add table inet llm4playbook",
            "nft 'add chain inet llm4playbook output_hook { type filter hook output priority 0; policy accept; }' 2>/dev/null || true",
            "nft flush chain inet llm4playbook output_hook",
            "nft add rule inet llm4playbook output_hook ct state established,related accept",
            "nft add rule inet llm4playbook output_hook oif lo accept",
        ]
        for ip in ipv4_block:
            command_lines.append(f"nft add rule inet llm4playbook output_hook ip daddr {ip} drop")
        for ip in ipv6_block:
            command_lines.append(f"nft add rule inet llm4playbook output_hook ip6 daddr {ip} drop")
        if ipv4_subnets:
            command_lines.append(
                "nft add rule inet llm4playbook output_hook ip daddr { "
                + ", ".join(ipv4_subnets)
                + " } accept"
            )
        if ipv6_subnets:
            command_lines.append(
                "nft add rule inet llm4playbook output_hook ip6 daddr { "
                + ", ".join(ipv6_subnets)
                + " } accept"
            )
        command_lines.extend(
            [
                "nft add rule inet llm4playbook output_hook drop",
                "nft list chain inet llm4playbook output_hook",
            ]
        )
        # INPUT chain — block inbound traffic (e.g. reattack from kali)
        command_lines.extend(
            [
                "nft 'add chain inet llm4playbook input_hook { type filter hook input priority 0; policy accept; }' 2>/dev/null || true",
                "nft flush chain inet llm4playbook input_hook",
                "nft add rule inet llm4playbook input_hook ct state established,related accept",
                "nft add rule inet llm4playbook input_hook iif lo accept",
            ]
        )
        for ip in ipv4_block:
            command_lines.append(f"nft add rule inet llm4playbook input_hook ip saddr {ip} drop")
        for ip in ipv6_block:
            command_lines.append(f"nft add rule inet llm4playbook input_hook ip6 saddr {ip} drop")
        if ipv4_subnets:
            command_lines.append(
                "nft add rule inet llm4playbook input_hook ip saddr { "
                + ", ".join(ipv4_subnets)
                + " } accept"
            )
        if ipv6_subnets:
            command_lines.append(
                "nft add rule inet llm4playbook input_hook ip6 saddr { "
                + ", ".join(ipv6_subnets)
                + " } accept"
            )
        command_lines.extend(
            [
                "nft add rule inet llm4playbook input_hook drop",
                "nft list chain inet llm4playbook input_hook",
            ]
        )
        result = docker_exec_fn(container_name, "\n".join(command_lines))
    else:
        return False, {
            "exit_code": None,
            "stdout": "",
            "stderr": f"Unsupported firewall backend selected: {backend}",
        }

    return result.returncode == 0, {
        "exit_code": result.returncode,
        "stdout": (result.stdout or "").strip(),
        "stderr": (result.stderr or "").strip(),
    }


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


def execute_isolation(
    container_name: str,
    args: dict[str, Any],
    docker_exec_fn: Callable[..., Any] = docker_exec,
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

    backend, probe_diagnostics = detect_backend(container_name, docker_exec_fn)
    diagnostics["backend_probe"] = probe_diagnostics
    if backend is None:
        return "failed", {
            "applied_backend": None,
            "allow_subnets": allow_subnets,
            "verification_output": "",
            "diagnostics": {
                **diagnostics,
                "error": "No supported firewall backend found (iptables/iptables-nft/nft).",
            },
        }

    success, apply_details = apply_isolation_rules(container_name, backend, allow_subnets, docker_exec_fn, block_ips=block_ips)
    diagnostics["apply_details"] = apply_details
    if not success:
        return "failed", {
            "applied_backend": backend,
            "allow_subnets": allow_subnets,
            "verification_output": apply_details.get("stdout", ""),
            "diagnostics": diagnostics,
        }

    return "success", {
        "applied_backend": backend,
        "allow_subnets": allow_subnets,
        "verification_output": apply_details.get("stdout", ""),
        "diagnostics": diagnostics,
        "applied_controls": [
            {
                "control": "network_isolation",
                "backend": backend,
                "allow_subnets": allow_subnets,
                "block_ips": block_ips,
            }
        ],
        "disabled_controls": [],
        "validated_controls": [
            {
                "control": "network_isolation",
                "backend": backend,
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
