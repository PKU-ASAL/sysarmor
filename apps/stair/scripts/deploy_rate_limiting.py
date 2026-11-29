from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("deploy_rate_limiting")
    max_connections_per_ip = int(args.get("max_connections_per_ip", 50) or 50)
    requests_per_second = int(args.get("requests_per_second", 20) or 20)
    block_period = int(args.get("block_period", 300) or 300)
    use_iptables = bool(args.get("use_iptables", True))
    whitelist_ips = [str(ip).strip() for ip in args.get("whitelist_ips", []) if str(ip).strip()]

    applied = []
    errors = []

    evasive_conf = "\n".join([
        "<IfModule mod_evasive20.c>",
        f"    DOSHashTableSize 3097",
        f"    DOSPageCount {requests_per_second}",
        f"    DOSSiteCount {requests_per_second * 5}",
        f"    DOSPageInterval 1",
        f"    DOSSiteInterval 1",
        f"    DOSBlockingPeriod {block_period}",
        "</IfModule>",
    ])

    apache_cmd = "\n".join([
        "set +e",
        "a2enmod evasive 2>/dev/null || a2enmod mod_evasive20 2>/dev/null || true",
        "a2enmod ratelimit 2>/dev/null || true",
        f"printf '%s\\n' {q(evasive_conf)} > /etc/apache2/conf-available/rate_limiting.conf",
        "a2enconf rate_limiting 2>&1",
        f"printf '%s\\n' {q(f'SetOutputFilter RATE_LIMIT{chr(10)}SetEnv rate-limit {requests_per_second * 1024}')} > /etc/apache2/conf-available/bandwidth_limit.conf",
        "a2enconf bandwidth_limit 2>&1",
    ])
    apache_result = docker_exec(container_name, apache_cmd)
    if apache_result.returncode == 0:
        applied.append("mod_evasive_config")
        applied.append("mod_ratelimit_config")
    else:
        errors.append({"action": "apache_rate_config", **command_result_dict(apache_result)})

    configtest = docker_exec(container_name, "apachectl -t 2>&1 || apache2ctl -t 2>&1")
    if configtest.returncode == 0:
        reload_result = docker_exec(container_name, "apachectl graceful 2>&1 || apache2ctl graceful 2>&1")
        if reload_result.returncode == 0:
            applied.append("apache_reloaded")
        else:
            errors.append({"action": "apache_reload", **command_result_dict(reload_result)})
    else:
        docker_exec(container_name, "\n".join([
            "set +e",
            "a2disconf rate_limiting 2>/dev/null || true",
            "a2disconf bandwidth_limit 2>/dev/null || true",
            "rm -f /etc/apache2/conf-available/rate_limiting.conf",
            "rm -f /etc/apache2/conf-available/bandwidth_limit.conf",
        ]))
        errors.append({"action": "configtest_failed", **command_result_dict(configtest)})

    if use_iptables:
        ipt_commands = [
            "set -eu",
            "iptables -N LLM4PB_RATELIMIT 2>/dev/null || true",
            "iptables -F LLM4PB_RATELIMIT",
            "iptables -C INPUT -p tcp --dport 80 -j LLM4PB_RATELIMIT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport 80 -j LLM4PB_RATELIMIT",
        ]
        for ip in whitelist_ips:
            ipt_commands.append(f"iptables -A LLM4PB_RATELIMIT -s {q(ip)} -j ACCEPT")
        ipt_commands.extend([
            f"iptables -A LLM4PB_RATELIMIT -p tcp --syn -m connlimit --connlimit-above {max_connections_per_ip} --connlimit-mask 32 -j DROP",
            f"iptables -A LLM4PB_RATELIMIT -p tcp --syn -m hashlimit --hashlimit-above {requests_per_second}/sec --hashlimit-burst {requests_per_second * 2} --hashlimit-mode srcip --hashlimit-name http_rate -j DROP",
            "iptables -A LLM4PB_RATELIMIT -j RETURN",
        ])
        ipt_result = docker_exec(container_name, "\n".join(ipt_commands))
        if ipt_result.returncode == 0:
            applied.append("iptables_connlimit")
            applied.append("iptables_hashlimit")
        else:
            errors.append({"action": "iptables_rate_limit", **command_result_dict(ipt_result)})

    status = "success" if applied and not errors else "failed"
    raise SystemExit(
        emit_result("deploy_rate_limiting", container_name, status, {
            "max_connections_per_ip": max_connections_per_ip,
            "requests_per_second": requests_per_second,
            "block_period": block_period,
            "use_iptables": use_iptables,
            "whitelist_ips": whitelist_ips,
            "applied": applied,
            "errors": errors,
        })
    )
