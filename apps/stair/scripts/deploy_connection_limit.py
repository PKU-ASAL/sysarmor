from common import command_result_dict, emit_result, host_exec, llm4pb_host_chain, parse_common_args, q


def _resolve_ip(container_name: str, field: str) -> str:
    result = host_exec(
        f"docker inspect {q(container_name)} --format "
        f"'{{{{range .NetworkSettings.Networks}}}}{{{{.{field}}}}}{{{{end}}}}'"
    )
    return (result.stdout or "").strip()


def build_connlimit_rules(cip: str, gateway: str, chain: str, target_ports: list[int],
                          max_new_conns_per_minute: int, max_concurrent_conns: int,
                          burst: int, block_action: str) -> list[str]:
    """Rate-limit inbound connections to the container on the host DOCKER-USER
    chain (connlimit + hashlimit per port). Container images carry no iptables;
    host modules auto-load. Host-originated traffic (OUTPUT path) never
    traverses DOCKER-USER, so the SLA monitor path is structurally immune."""
    lines = [
        "set -eu",
        f"iptables -N {chain} 2>/dev/null || true",
        f"iptables -F {chain}",
        f"iptables -C DOCKER-USER -d {cip} -j {chain} 2>/dev/null || iptables -I DOCKER-USER 1 -d {cip} -j {chain}",
        f"iptables -A {chain} -s {gateway} -j ACCEPT",
    ]
    for port in target_ports:
        lines.extend(
            [
                f"iptables -A {chain} -p tcp --dport {int(port)} --syn -m connlimit --connlimit-above {max_concurrent_conns} --connlimit-mask 32 -j {q(block_action)}",
                f"iptables -A {chain} -p tcp --dport {int(port)} --syn -m hashlimit --hashlimit-above {max_new_conns_per_minute}/min --hashlimit-burst {burst} --hashlimit-mode srcip --hashlimit-name cl_{int(port)} -j {q(block_action)}",
            ]
        )
    lines.extend(
        [
            f"iptables -A {chain} -j RETURN",
            f"iptables -S {chain}",
            "iptables -S DOCKER-USER",
        ]
    )
    return lines


if __name__ == "__main__":
    container_name, args = parse_common_args("deploy_connection_limit")
    target_ports = [int(p) for p in args.get("target_ports", []) if str(p).strip()]
    max_new_conns_per_minute = int(args.get("max_new_conns_per_minute", 20) or 20)
    max_concurrent_conns = int(args.get("max_concurrent_conns", 10) or 10)
    burst = int(args.get("burst", 5) or 5)
    block_action = str(args.get("block_action", "DROP")).strip() or "DROP"

    if not target_ports:
        raise SystemExit(
            emit_result("deploy_connection_limit", container_name, "failed", {"error": "target_ports is required"})
        )

    cip = _resolve_ip(container_name, "IPAddress")
    if not cip:
        raise SystemExit(
            emit_result(
                "deploy_connection_limit",
                container_name,
                "failed",
                {"error": f"cannot resolve IP for container {container_name}"},
            )
        )
    gateway = _resolve_ip(container_name, "Gateway") or "10.204.0.1"
    chain = llm4pb_host_chain(container_name, "CL", host_exec)

    lines = build_connlimit_rules(
        cip, gateway, chain, target_ports,
        max_new_conns_per_minute, max_concurrent_conns, burst, block_action,
    )
    apply_result = host_exec("\n".join(lines))

    applied = []
    errors = []
    if apply_result.returncode == 0:
        for port in target_ports:
            applied.append(f"connlimit:{port}:max_concurrent={max_concurrent_conns}")
            applied.append(f"hashlimit:{port}:max_new={max_new_conns_per_minute}/min")
    else:
        errors.append({"action": "iptables_connection_limit", **command_result_dict(apply_result)})

    verify_result = host_exec(f"iptables -S {chain} 2>/dev/null")
    status = "success" if applied and not errors else "failed"
    raise SystemExit(
        emit_result("deploy_connection_limit", container_name, status, {
            "container_ip": cip,
            "chain": chain,
            "target_ports": target_ports,
            "max_new_conns_per_minute": max_new_conns_per_minute,
            "max_concurrent_conns": max_concurrent_conns,
            "burst": burst,
            "block_action": block_action,
            "applied": applied,
            "errors": errors,
            "verification": command_result_dict(verify_result),
        })
    )
