import secrets
import string

from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


def _generate_password(length: int = 18) -> str:
    alphabet = string.ascii_letters + string.digits + "-_"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _validate_paths(target_paths: list[str]) -> list[str]:
    safe_paths = []
    for path in target_paths:
        normalized = str(path).strip()
        if not normalized.startswith("/"):
            continue
        safe_paths.append(normalized)
    return safe_paths


def _detect_ftp_service(container_name: str) -> str:
    """Detect whether the FTP service is vsftpd or a custom Python ftp_server.py."""
    result = docker_exec(container_name, "set +e\nps -ef | grep -v grep | grep -E 'vsftpd|ftp_server' | head -3")
    output = result.stdout or ""
    if "ftp_server" in output:
        return "python_ftp_server"
    return "vsftpd"


def _restart_python_ftp_with_new_password(container_name: str, target_users: list[str]) -> tuple[bool, dict]:
    """Restart the custom Python FTP server with a rotated password to deny access with old credentials.

    This is a generic approach: find the running ftp_server.py command line, replace the
    --password argument with a new random password, kill the old process, and start the new one.
    """
    find_cmd = "\n".join([
        "set +e",
        "ps -eo args= | grep -F ftp_server | grep -v grep | head -1",
    ])
    find_result = docker_exec(container_name, find_cmd)
    cmdline = (find_result.stdout or "").strip()
    if not cmdline:
        return False, {"error": "python_ftp_server_not_found"}

    new_password = _generate_password()
    # Replace --password <old> with --password <new> in the command line.
    # new_password is safe (alphanumeric + dash/underscore only) so no quoting needed in sed.
    # NOTE: We use pgrep+kill instead of pkill -f because docker exec runs
    # sh -lc "command" — pkill -f would match the shell process itself and kill
    # the entire exec session before the restart can happen.
    restart_cmd = "\n".join([
        "set +e",
        f"OLD_CMD={q(cmdline)}",
        f"NEW_CMD=$(echo \"$OLD_CMD\" | sed -E 's/--password[= ][^ ]+/--password {new_password}/')",
        "FTP_PID=$(pgrep -f 'python3.*ftp_server' | head -1)",
        "if [ -n \"$FTP_PID\" ]; then kill $FTP_PID 2>/dev/null; fi",
        "sleep 2",
        "nohup $NEW_CMD > /tmp/ftp_server_restart.out 2>&1 &",
        "sleep 3",
        "if ! ps -eo args= | grep -F ftp_server | grep -v grep > /dev/null; then",
        "  cat /tmp/ftp_server_restart.out >&2 2>/dev/null",
        "fi",
        "ps -eo args= | grep -F ftp_server | grep -v grep | head -1",
    ])
    restart_result = docker_exec(container_name, restart_cmd)
    alive = "ftp_server" in (restart_result.stdout or "")
    if alive:
        return True, {"restarted": True, "locked_users": target_users, "method": "password_rotation"}
    return False, {"error": "ftp_server_restart_failed", "stderr": restart_result.stderr.strip()}


if __name__ == "__main__":
    container_name, args = parse_common_args("deploy_ftp_access_control")
    config_path = str(args.get("config_path", "/etc/vsftpd.conf")).strip() or "/etc/vsftpd.conf"
    target_users = [str(user).strip() for user in args.get("target_users", []) if str(user).strip()]
    block_ips = [str(ip).strip() for ip in args.get("block_ips", []) if str(ip).strip()]
    upload_dirs = _validate_paths(args.get("upload_dirs", []))
    disable_anonymous = bool(args.get("disable_anonymous", True))
    writable_upload_only = bool(args.get("writable_upload_only", True))
    applied = []
    errors = []

    ftp_type = _detect_ftp_service(container_name)

    if ftp_type == "vsftpd":
        update_lines = ["set -eu", f"CFG={q(config_path)}", "touch \"$CFG\""]
        directives = {}
        if disable_anonymous:
            directives["anonymous_enable"] = "NO"
        if writable_upload_only:
            directives["write_enable"] = "YES"
            directives["anon_upload_enable"] = "NO"
            directives["anon_mkdir_write_enable"] = "NO"
        for key, value in directives.items():
            update_lines.extend([
                f"KEY={q(key)}",
                f"VAL={q(value)}",
                'if grep -qE "^\\s*#?\\s*$KEY=" "$CFG" 2>/dev/null; then',
                '  sed -i "s/^\\s*#\\?\\s*$KEY=.*/$KEY=$VAL/" "$CFG"',
                "else",
                '  printf "%s=%s\\n" "$KEY" "$VAL" >> "$CFG"',
                "fi",
            ])
        cfg_result = docker_exec(container_name, "\n".join(update_lines))
        if cfg_result.returncode == 0:
            applied.extend([f"{key}={value}" for key, value in directives.items()])
        else:
            errors.append({"action": "update_config", **command_result_dict(cfg_result)})
    else:
        ok, detail = _restart_python_ftp_with_new_password(container_name, target_users)
        if ok:
            applied.append("detected_python_ftp_server")
            for user in target_users:
                applied.append(f"lock_user:{user}")
        else:
            errors.append({"action": "restart_python_ftp", **detail})

    for upload_dir in upload_dirs:
        chmod_result = docker_exec(container_name, f"set -eu\nchmod 0750 {q(upload_dir)}")
        if chmod_result.returncode == 0:
            applied.append(f"chmod:{upload_dir}:0750")
        else:
            errors.append({"action": "chmod_upload_dir", "path": upload_dir, **command_result_dict(chmod_result)})

    for target_user in target_users:
        lock_result = docker_exec(container_name, f"set -eu\npasswd -l {q(target_user)}")
        if lock_result.returncode == 0:
            applied.append(f"lock_user:{target_user}")
        else:
            errors.append({"action": "lock_user", "user": target_user, **command_result_dict(lock_result)})

    for ip in block_ips:
        block_result = docker_exec(container_name, f"set -eu\niptables -C INPUT -s {q(ip)} -p tcp --dport 21 -j DROP 2>/dev/null || iptables -I INPUT 1 -s {q(ip)} -p tcp --dport 21 -j DROP")
        if block_result.returncode == 0:
            applied.append(f"block_ip:{ip}")
        else:
            errors.append({"action": "block_ip", "ip": ip, **command_result_dict(block_result)})

    validate_result = docker_exec(container_name, "set +e\nps -ef | grep -E 'vsftpd|ftp_server' | grep -v grep >/dev/null 2>&1; echo $?")
    service_alive = (validate_result.stdout or "").strip().splitlines()[-1:] == ["0"]
    status = "success" if applied and not errors else "failed"
    raise SystemExit(
        emit_result("deploy_ftp_access_control", container_name, status, {
            "ftp_type": ftp_type,
            "config_path": config_path,
            "target_users": target_users,
            "block_ips": block_ips,
            "upload_dirs": upload_dirs,
            "applied": applied,
            "errors": errors,
            "service_alive": service_alive,
            "validation": command_result_dict(validate_result),
        })
    )
