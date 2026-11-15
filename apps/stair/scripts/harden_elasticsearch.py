from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("harden_elasticsearch")
    config_path = str(args.get("config_path", "/etc/elasticsearch/elasticsearch.yml")).strip() or "/etc/elasticsearch/elasticsearch.yml"
    disable_dynamic_scripting = bool(args.get("disable_dynamic_scripting", True))
    bind_host = str(args.get("bind_host", "")).strip()
    block_ips = [str(ip).strip() for ip in args.get("block_ips", []) if str(ip).strip()]
    restart_service = bool(args.get("restart_service", False))

    applied = []
    errors = []

    yaml_lines = []
    if disable_dynamic_scripting:
        yaml_lines.append("script.disable_dynamic: true")
        yaml_lines.append("script.groovy.sandbox.enabled: false")
    if bind_host:
        yaml_lines.append(f"network.host: {bind_host}")

    if yaml_lines:
        append_content = "\n".join(yaml_lines)
        config_cmd = "\n".join([
            "set -eu",
            f"CFG={q(config_path)}",
            "mkdir -p $(dirname \"$CFG\")",
            "touch \"$CFG\"",
        ])
        for line in yaml_lines:
            key = line.split(":")[0].strip()
            value = ":".join(line.split(":")[1:]).strip()
            config_cmd += f"\nsed -i '/^\\s*{key}/d' \"$CFG\""
            config_cmd += f"\nprintf '%s\\n' {q(line)} >> \"$CFG\""

        cfg_result = docker_exec(container_name, config_cmd)
        if cfg_result.returncode == 0:
            applied.extend(yaml_lines)
        else:
            errors.append({"action": "update_config", **command_result_dict(cfg_result)})

    for ip in block_ips:
        block_result = docker_exec(
            container_name,
            f"set -eu\n(iptables -C INPUT -s {q(ip)} -p tcp --dport 9200 -j DROP 2>/dev/null || iptables -I INPUT 1 -s {q(ip)} -p tcp --dport 9200 -j DROP)",
        )
        if block_result.returncode == 0:
            applied.append(f"block_ip:{ip}")
        else:
            errors.append({"action": "block_ip", "ip": ip, **command_result_dict(block_result)})

    restart_output = ""
    if restart_service and applied:
        restart_cmd = "\n".join([
            "set +e",
            "ES_PID=$(pgrep -f elasticsearch | head -1)",
            "if [ -n \"$ES_PID\" ]; then kill $ES_PID 2>/dev/null; fi",
            "sleep 1",
            "if command -v systemctl >/dev/null 2>&1; then systemctl restart elasticsearch 2>&1; fi",
            "if command -v service >/dev/null 2>&1; then service elasticsearch restart 2>&1; fi",
            "sleep 2",
            "ps -ef | grep -F elasticsearch | grep -v grep | head -3",
        ])
        restart_result = docker_exec(container_name, restart_cmd)
        restart_output = (restart_result.stdout or "").strip()
        if restart_result.returncode == 0:
            applied.append("service_restarted")
        else:
            errors.append({"action": "restart", **command_result_dict(restart_result)})

    verify_result = docker_exec(container_name, f"set +e\ncat {q(config_path)} 2>/dev/null | grep -E '(script|network)' | head -10")
    status = "success" if applied and not errors else "failed"
    raise SystemExit(
        emit_result("harden_elasticsearch", container_name, status, {
            "config_path": config_path,
            "applied": applied,
            "errors": errors,
            "restart_output": restart_output,
            "verification": command_result_dict(verify_result),
        })
    )
