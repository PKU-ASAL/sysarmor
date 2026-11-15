from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("deploy_host_firewall_policy")
    allow_subnets = [str(item).strip() for item in args.get("allow_subnets", []) if str(item).strip()]
    block_ips = [str(item).strip() for item in args.get("block_ips", []) if str(item).strip()]
    allow_tcp_ports = [int(item) for item in args.get("allow_tcp_ports", []) if str(item).strip()]
    allow_udp_ports = [int(item) for item in args.get("allow_udp_ports", []) if str(item).strip()]
    default_input_policy = str(args.get("default_input_policy", "DROP")).strip() or "DROP"

    commands = [
        "set -eu",
        "iptables -N LLM4PB_HOST_FW 2>/dev/null || true",
        "iptables -F LLM4PB_HOST_FW",
        "iptables -C INPUT -j LLM4PB_HOST_FW 2>/dev/null || iptables -I INPUT 1 -j LLM4PB_HOST_FW",
        "iptables -A LLM4PB_HOST_FW -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "iptables -A LLM4PB_HOST_FW -i lo -j ACCEPT",
    ]
    for ip in block_ips:
        commands.append(f"iptables -A LLM4PB_HOST_FW -s {q(ip)} -j DROP")
    for subnet in allow_subnets:
        commands.append(f"iptables -A LLM4PB_HOST_FW -s {q(subnet)} -j ACCEPT")
    for port in allow_tcp_ports:
        commands.append(f"iptables -A LLM4PB_HOST_FW -p tcp --dport {port} -j ACCEPT")
    for port in allow_udp_ports:
        commands.append(f"iptables -A LLM4PB_HOST_FW -p udp --dport {port} -j ACCEPT")
    commands.append(f"iptables -A LLM4PB_HOST_FW -j {q(default_input_policy)}")
    commands.append("iptables -S LLM4PB_HOST_FW")

    result = docker_exec(container_name, "\n".join(commands))
    status = "success" if result.returncode == 0 else "failed"
    applied_controls = [
        {
            "control": "host_firewall_policy",
            "allow_subnets": allow_subnets,
            "block_ips": block_ips,
            "allow_tcp_ports": allow_tcp_ports,
            "allow_udp_ports": allow_udp_ports,
            "default_input_policy": default_input_policy,
        }
    ] if status == "success" else []
    raise SystemExit(
        emit_result("deploy_host_firewall_policy", container_name, status, {
            "allow_subnets": allow_subnets,
            "block_ips": block_ips,
            "allow_tcp_ports": allow_tcp_ports,
            "allow_udp_ports": allow_udp_ports,
            "default_input_policy": default_input_policy,
            "applied_controls": applied_controls,
            "disabled_controls": [],
            "validated_controls": applied_controls,
            "overbroad_controls": [],
            "failed_controls": [] if status == "success" else [{"control": "host_firewall_policy", **command_result_dict(result)}],
            "control_effectiveness_tests": [],
            **command_result_dict(result),
        })
    )
