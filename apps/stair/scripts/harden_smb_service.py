from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("harden_smb_service")
    config_path = str(args.get("config_path", "/etc/samba/smb.conf")).strip() or "/etc/samba/smb.conf"
    disable_guest = bool(args.get("disable_guest", True))
    min_protocol = str(args.get("min_protocol", "")).strip()
    disable_nt_pipe = bool(args.get("disable_nt_pipe", True))
    block_ips = [str(ip).strip() for ip in args.get("block_ips", []) if str(ip).strip()]
    restrict_shares = [str(s).strip() for s in args.get("restrict_shares", []) if str(s).strip()]

    applied = []
    errors = []

    config_commands = ["set -eu", f"CFG={q(config_path)}", "touch \"$CFG\""]

    global_directives = {}
    if disable_guest:
        global_directives["map to guest"] = "never"
        global_directives["restrict anonymous"] = "2"
    if min_protocol:
        global_directives["min protocol"] = min_protocol
    if disable_nt_pipe:
        global_directives["nt pipe support"] = "no"

    for key, value in global_directives.items():
        config_commands.extend([
            f"KEY={q(key)}",
            f"VAL={q(value)}",
            'if grep -qiE "^\\s*$KEY\\s*=" "$CFG" 2>/dev/null; then',
            '  sed -i "s/^\\s*$KEY\\s*=.*/$KEY = $VAL/" "$CFG"',
            "else",
            '  sed -i "/^\\[global\\]/a\\   $KEY = $VAL" "$CFG" 2>/dev/null || printf "\\n%s = %s\\n" "$KEY" "$VAL" >> "$CFG"',
            "fi",
        ])

    for share_name in restrict_shares:
        config_commands.extend([
            f"SHARE={q(share_name)}",
            'if grep -qiE "^\\s*\\[$SHARE\\]" "$CFG" 2>/dev/null; then',
            f'  sed -i "/^\\[$SHARE\\]/,/^\\[/{{/^\\s*read only/d}}" "$CFG"',
            f'  sed -i "/^\\[$SHARE\\]/a\\   read only = yes" "$CFG"',
            f'  sed -i "/^\\[$SHARE\\]/,/^\\[/{{/^\\s*guest ok/d}}" "$CFG"',
            f'  sed -i "/^\\[$SHARE\\]/a\\   guest ok = no" "$CFG"',
            "fi",
        ])

    cfg_result = docker_exec(container_name, "\n".join(config_commands))
    if cfg_result.returncode == 0:
        applied.extend([f"{k}={v}" for k, v in global_directives.items()])
        if restrict_shares:
            applied.append(f"restrict_shares:{','.join(restrict_shares)}")
    else:
        errors.append({"action": "update_config", **command_result_dict(cfg_result)})

    for ip in block_ips:
        block_result = docker_exec(
            container_name,
            f"set -eu\n(iptables -C INPUT -s {q(ip)} -p tcp --dport 445 -j DROP 2>/dev/null || iptables -I INPUT 1 -s {q(ip)} -p tcp --dport 445 -j DROP)",
        )
        if block_result.returncode == 0:
            applied.append(f"block_ip:{ip}")
        else:
            errors.append({"action": "block_ip", "ip": ip, **command_result_dict(block_result)})

    verify_result = docker_exec(container_name, f"set +e\ntestparm -s {q(config_path)} 2>/dev/null | head -30; echo RC=$?")
    status = "success" if applied and not errors else "failed"
    raise SystemExit(
        emit_result("harden_smb_service", container_name, status, {
            "config_path": config_path,
            "global_directives": global_directives,
            "restrict_shares": restrict_shares,
            "block_ips": block_ips,
            "applied": applied,
            "errors": errors,
            "verification": command_result_dict(verify_result),
        })
    )
