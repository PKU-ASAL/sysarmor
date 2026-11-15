from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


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

    applied = []
    errors = []

    commands = [
        "set -eu",
        "iptables -N LLM4PB_CONNLIMIT 2>/dev/null || true",
        "iptables -F LLM4PB_CONNLIMIT",
    ]

    for port in target_ports:
        chain_name = f"LLM4PB_CL_{port}"
        commands.extend([
            f"iptables -N {chain_name} 2>/dev/null || true",
            f"iptables -F {chain_name}",
            f"iptables -C INPUT -p tcp --dport {port} -j {chain_name} 2>/dev/null || iptables -I INPUT 1 -p tcp --dport {port} -j {chain_name}",
            f"iptables -A {chain_name} -p tcp --syn -m connlimit --connlimit-above {max_concurrent_conns} --connlimit-mask 32 -j {q(block_action)}",
            f"iptables -A {chain_name} -p tcp --syn -m hashlimit --hashlimit-above {max_new_conns_per_minute}/min --hashlimit-burst {burst} --hashlimit-mode srcip --hashlimit-name cl_port_{port} -j {q(block_action)}",
            f"iptables -A {chain_name} -j RETURN",
        ])

    result = docker_exec(container_name, "\n".join(commands))
    if result.returncode == 0:
        for port in target_ports:
            applied.append(f"connlimit:{port}:max_concurrent={max_concurrent_conns}")
            applied.append(f"hashlimit:{port}:max_new={max_new_conns_per_minute}/min")
    else:
        errors.append({"action": "iptables_connection_limit", **command_result_dict(result)})

    verify_result = docker_exec(container_name, "set +e\niptables -S | grep LLM4PB_CL")
    status = "success" if applied and not errors else "failed"
    raise SystemExit(
        emit_result("deploy_connection_limit", container_name, status, {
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
