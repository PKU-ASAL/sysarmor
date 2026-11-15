from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


DEFAULT_HARDENING_PARAMS = {
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.default.rp_filter": "1",
    "net.ipv4.tcp_max_syn_backlog": "4096",
    "net.core.somaxconn": "1024",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
}


if __name__ == "__main__":
    container_name, args = parse_common_args("harden_kernel_network")
    enable_syn_cookies = args.get("enable_syn_cookies", True)
    enable_rp_filter = args.get("enable_rp_filter", True)
    tcp_max_syn_backlog = args.get("tcp_max_syn_backlog", None)
    somaxconn = args.get("somaxconn", None)
    disable_icmp_redirect = args.get("disable_icmp_redirect", True)
    custom_params = args.get("custom_params", {})

    params_to_set = {}

    if enable_syn_cookies:
        params_to_set["net.ipv4.tcp_syncookies"] = "1"
    if enable_rp_filter:
        params_to_set["net.ipv4.conf.all.rp_filter"] = "1"
        params_to_set["net.ipv4.conf.default.rp_filter"] = "1"
    if tcp_max_syn_backlog is not None:
        params_to_set["net.ipv4.tcp_max_syn_backlog"] = str(int(tcp_max_syn_backlog))
    if somaxconn is not None:
        params_to_set["net.core.somaxconn"] = str(int(somaxconn))
    if disable_icmp_redirect:
        params_to_set["net.ipv4.conf.all.accept_redirects"] = "0"
        params_to_set["net.ipv4.conf.default.accept_redirects"] = "0"
        params_to_set["net.ipv4.conf.all.send_redirects"] = "0"
        params_to_set["net.ipv4.icmp_echo_ignore_broadcasts"] = "1"

    if isinstance(custom_params, dict):
        for key, value in custom_params.items():
            params_to_set[str(key).strip()] = str(value).strip()

    if not params_to_set:
        params_to_set = dict(DEFAULT_HARDENING_PARAMS)

    applied = []
    errors = []

    sysctl_commands = ["set +e"]
    for key, value in params_to_set.items():
        sysctl_commands.append(f"sysctl -w {q(key)}={q(value)} 2>&1")

    result = docker_exec(container_name, "\n".join(sysctl_commands))
    output_lines = (result.stdout or "").strip().splitlines()

    for line in output_lines:
        if "=" in line and "error" not in line.lower() and "invalid" not in line.lower():
            applied.append(line.strip())
        elif "error" in line.lower() or "invalid" in line.lower():
            errors.append({"line": line.strip()})

    verify_result = docker_exec(
        container_name,
        "set +e\n" + "\n".join(f"sysctl {q(key)} 2>/dev/null" for key in params_to_set.keys()),
    )

    status = "success" if applied and not errors else "failed"
    raise SystemExit(
        emit_result("harden_kernel_network", container_name, status, {
            "params_requested": params_to_set,
            "applied": applied,
            "errors": errors,
            "verification": command_result_dict(verify_result),
        })
    )
