from common import command_result_dict, emit_result, host_exec, llm4pb_host_chain, parse_common_args, q


def _resolve_ip(exec_fn, container_name: str, field: str) -> str:
    result = exec_fn(
        f"docker inspect {q(container_name)} --format "
        f"'{{{{range .NetworkSettings.Networks}}}}{{{{.{field}}}}}{{{{end}}}}'"
    )
    return (result.stdout or "").strip()


def build_host_rules(cip: str, gateway: str, chain: str, args: dict) -> list[str]:
    """Inbound filtering of the container on the host DOCKER-USER chain.

    Faithful mapping of the in-container INPUT policy: ESTABLISHED/RELATED
    and management gateway survive, block_ips DROP before allow_subnets
    ACCEPT, port allows, final default policy. Host-originated traffic
    (OUTPUT path) never traverses DOCKER-USER, so the SLA/IR path from the
    host is structurally immune.
    """
    allow_subnets = [str(item).strip() for item in args.get("allow_subnets", []) if str(item).strip()]
    block_ips = [str(item).strip() for item in args.get("block_ips", []) if str(item).strip()]
    allow_tcp_ports = [int(p) for p in args.get("allow_tcp_ports", []) if str(p).strip()]
    allow_udp_ports = [int(p) for p in args.get("allow_udp_ports", []) if str(p).strip()]
    default_input_policy = str(args.get("default_input_policy", "DROP")).strip() or "DROP"
    if default_input_policy not in ("DROP", "REJECT", "ACCEPT"):
        default_input_policy = "DROP"

    lines = [
        "set -eu",
        f"iptables -N {chain} 2>/dev/null || true",
        f"iptables -F {chain}",
        f"iptables -C DOCKER-USER -d {cip} -j {chain} 2>/dev/null || iptables -I DOCKER-USER 1 -d {cip} -j {chain}",
        f"iptables -A {chain} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        f"iptables -A {chain} -s {gateway} -j ACCEPT",
    ]
    for ip in block_ips:
        lines.append(f"iptables -A {chain} -s {q(ip)} -j DROP")
    for subnet in allow_subnets:
        lines.append(f"iptables -A {chain} -s {q(subnet)} -j ACCEPT")
    for port in allow_tcp_ports:
        lines.append(f"iptables -A {chain} -p tcp --dport {int(port)} -j ACCEPT")
    for port in allow_udp_ports:
        lines.append(f"iptables -A {chain} -p udp --dport {int(port)} -j ACCEPT")
    lines.extend(
        [
            f"iptables -A {chain} -j {default_input_policy}",
            f"iptables -S {chain}",
            "iptables -S DOCKER-USER",
        ]
    )
    return lines


if __name__ == "__main__":
    container_name, args = parse_common_args("deploy_host_firewall_policy")
    cip = _resolve_ip(host_exec, container_name, "IPAddress")
    if not cip:
        raise SystemExit(
            emit_result(
                "deploy_host_firewall_policy",
                container_name,
                "failed",
                {"error": f"cannot resolve IP for container {container_name}"},
            )
        )
    gateway = _resolve_ip(host_exec, container_name, "Gateway") or "10.204.0.1"
    chain = llm4pb_host_chain(container_name, "FW", host_exec)
    lines = build_host_rules(cip, gateway, chain, args)
    apply_result = host_exec("\n".join(lines))
    status = "success" if apply_result.returncode == 0 else "failed"
    raise SystemExit(
        emit_result(
            "deploy_host_firewall_policy",
            container_name,
            status,
            {
                "container_ip": cip,
                "chain": chain,
                "default_input_policy": str(args.get("default_input_policy", "DROP")),
                "applied": [chain] if status == "success" else [],
                "errors": [] if status == "success" else [{"action": "host_iptables", **command_result_dict(apply_result)}],
                "verification": command_result_dict(
                    host_exec(f"iptables -S {chain}")
                ),
            },
        )
    )
