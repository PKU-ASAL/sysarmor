import secrets
import string

from common import docker_exec, emit_result, parse_common_args, q


ROTATION_RECEIPT_DIR = "/tmp/llm4playbook/rotation_receipts"

# Service name → process_name mapping for auto-inference when LLM only
# provides the service_name without a concrete process_name.
_SERVICE_PROCESS_MAP = {
    "ftp": "ftp_server.py",
    "ftpd": "ftp_server.py",
    "vsftpd": "vsftpd",
    "proftpd": "proftpd",
    "sshd": "sshd",
    "ssh": "sshd",
    "httpd": "apache2",
    "apache": "apache2",
    "apache2": "apache2",
    "nginx": "nginx",
    "mysql": "mysqld",
    "mysqld": "mysqld",
    "postgresql": "postgres",
    "postgres": "postgres",
    "redis": "redis-server",
    "redis-server": "redis-server",
    "samba": "smbd",
    "smbd": "smbd",
    "cron": "cron",
}


def _generate_password(length: int = 18) -> str:
    alphabet = string.ascii_letters + string.digits + "-_"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _rotate_linux_users(container_name: str, target_users: list[str]) -> tuple[list[str], list[dict], list[dict]]:
    rotated = []
    errors = []
    receipts = []
    docker_exec(container_name, f"set -eu\nmkdir -p {q(ROTATION_RECEIPT_DIR)}")
    for user_name in target_users:
        password = _generate_password()
        receipt_path = f"{ROTATION_RECEIPT_DIR}/{user_name}.receipt"
        command = "\n".join(
            [
                "set -eu",
                f"if ! getent passwd {q(user_name)} >/dev/null 2>&1; then exit 3; fi",
                f"printf '%s:%s\\n' {q(user_name)} {q(password)} | chpasswd",
                f"printf '%s\\n' {q('rotated_user=' + user_name)} {q('receipt_path=' + receipt_path)} > {q(receipt_path)}",
                f"chmod 600 {q(receipt_path)}",
            ]
        )
        result = docker_exec(container_name, command)
        if result.returncode == 0:
            rotated.append(user_name)
            receipts.append({"user": user_name, "receipt_path": receipt_path})
        else:
            errors.append({"user": user_name, "stderr": result.stderr.strip(), "exit_code": result.returncode})

    # Also rotate password for any Python FTP server running under a target user.
    # If the FTP server is already dead (e.g. from a prior rotation), skip quietly
    # instead of reporting an error — the credentials are already rotated.
    for user_name in target_users:
        ftp_cmd = "\n".join([
            "set +e",
            f"ps -eo args= | grep -F ftp_server | grep -F {q(user_name)} | grep -v grep | head -1",
        ])
        ftp_result = docker_exec(container_name, ftp_cmd)
        ftp_cmdline = (ftp_result.stdout or "").strip()
        if not ftp_cmdline:
            continue
        if "--password" in ftp_cmdline:
            new_ftp_password = _generate_password()
            # Use pgrep+kill instead of pkill -f to avoid killing the docker exec shell itself
            restart_cmd = "\n".join([
                "set +e",
                f"OLD_CMD={q(ftp_cmdline)}",
                f"NEW_CMD=$(echo \"$OLD_CMD\" | sed -E 's/--password[= ][^ ]+/--password {new_ftp_password}/')",
                "FTP_PID=$(pgrep -f 'python3.*ftp_server' | head -1)",
                "if [ -n \"$FTP_PID\" ]; then kill $FTP_PID 2>/dev/null; fi",
                "sleep 1",
                "nohup $NEW_CMD > /dev/null 2>&1 &",
                "sleep 2",
                "ps -eo args= | grep -F ftp_server | grep -v grep | head -1",
            ])
            restart_result = docker_exec(container_name, restart_cmd)
            if "ftp_server" in (restart_result.stdout or ""):
                receipts.append({"user": user_name, "service": "ftp_server", "method": "password_rotation"})
            else:
                errors.append({"user": user_name, "service": "ftp_server", "error": "restart_failed"})

    return rotated, errors, receipts


def _rotate_service_password(
    container_name: str, process_name: str, old_password: str, password_flag: str,
    config_file: str = "", config_key: str = "",
) -> tuple[bool, dict]:
    new_password = _generate_password()

    if config_file and config_key:
        rotate_cmd = "\n".join([
            "set -eu",
            f"if [ ! -f {q(config_file)} ]; then exit 3; fi",
            f"sed -i 's|{q(config_key)}.*|{config_key} = {new_password}|' {q(config_file)} 2>/dev/null"
            f" || sed -i 's|{q(config_key)}:.*|{config_key}: {new_password}|' {q(config_file)} 2>/dev/null"
            f" || sed -i 's|\"\\?{q(config_key)}\"\\?\\s*[:=].*|{config_key} = {new_password}|' {q(config_file)}",
        ])
        rotate_result = docker_exec(container_name, rotate_cmd)
        if rotate_result.returncode != 0:
            return False, {"error": "config_file_rotation_failed", "config_file": config_file, "stderr": rotate_result.stderr.strip()}
        if process_name:
            docker_exec(container_name, f"set +e\nSVC_PID=$(pgrep -f {q(process_name)} | head -1)\nif [ -n \"$SVC_PID\" ]; then kill -HUP $SVC_PID 2>/dev/null; fi")
        return True, {"process_name": process_name, "config_file": config_file, "method": "config_file"}

    find_cmd = "\n".join([
        "set +e",
        f"CMDLINE=$(ps -eo args= | grep -F {q(process_name)} | grep -v grep | head -1)",
        'if [ -z "$CMDLINE" ]; then echo __NOT_FOUND__; exit 0; fi',
        'echo "$CMDLINE"',
    ])
    find_result = docker_exec(container_name, find_cmd)
    cmdline = find_result.stdout.strip()

    if not cmdline or cmdline == "__NOT_FOUND__":
        return True, {"process_name": process_name, "restarted": False,
                       "method": "skipped", "reason": "process_not_running_nothing_to_rotate"}

    if old_password and old_password in cmdline:
        new_cmdline = cmdline.replace(old_password, new_password)
    elif password_flag:
        import re
        pattern = re.escape(password_flag) + r'\s+\S+'
        replacement = f"{password_flag} {new_password}"
        new_cmdline, count = re.subn(pattern, replacement, cmdline)
        if count == 0:
            return False, {"error": "password_flag_not_found_in_cmdline", "flag": password_flag, "cmdline_snippet": cmdline[:200]}
    else:
        return False, {"error": "cannot_locate_password_in_cmdline", "cmdline_snippet": cmdline[:200],
                       "hint": "Provide config_file and config_key for file-based password rotation"}

    restart_cmd = "\n".join([
        "set +e",
        f"SVC_PID=$(pgrep -f {q(process_name)} | head -1)",
        "if [ -n \"$SVC_PID\" ]; then kill $SVC_PID 2>/dev/null; fi",
        "sleep 1",
        f"nohup {new_cmdline} > /dev/null 2>&1 &",
        "sleep 2",
        f"ps -eo args= | grep -F {q(process_name)} | grep -v grep | head -1",
    ])
    restart_result = docker_exec(container_name, restart_cmd)
    alive = process_name in restart_result.stdout
    return alive, {"process_name": process_name, "restarted": alive, "method": "cmdline"}


if __name__ == "__main__":
    container_name, args = parse_common_args("rotate_credentials")
    target_users = [str(user) for user in args.get("target_users", []) if str(user).strip()]
    service_rotations = args.get("service_rotations", [])

    rotated_users, errors, rotation_receipts = _rotate_linux_users(container_name, target_users)

    rotated_services = []
    for svc in service_rotations:
        process_name = str(svc.get("process_name", "")).strip()
        service_name = str(svc.get("service_name", "")).strip()
        old_password = str(svc.get("old_password", "")).strip()
        password_flag = str(svc.get("password_flag", "")).strip()
        config_file = str(svc.get("config_file", "")).strip()
        config_key = str(svc.get("config_key", "")).strip()
        # Auto-infer process_name from service_name when missing.
        if not process_name and not config_file and service_name:
            inferred = _SERVICE_PROCESS_MAP.get(service_name.lower())
            if inferred:
                process_name = inferred
            else:
                errors.append({"service": svc, "error": "missing process_name or config_file", "hint": f"No auto-inference mapping for service_name={service_name}"})
                continue
        if not process_name and not config_file:
            errors.append({"service": svc, "error": "missing process_name or config_file"})
            continue
        ok, detail = _rotate_service_password(
            container_name, process_name, old_password, password_flag,
            config_file=config_file, config_key=config_key,
        )
        if ok:
            rotated_services.append(detail)
        else:
            errors.append(detail)

    # Status logic: if user passwords were successfully rotated, treat
    # service-level errors (e.g. process_not_found when the service was
    # already killed by a prior action) as non-blocking — the primary goal
    # of credential rotation is accomplished.
    user_errors = [
        e for e in errors
        if isinstance(e, dict) and "user" in e and "service" not in str(e)
    ]
    status = "success" if rotated_users and not user_errors else ("success" if (rotated_users or rotated_services) and not errors else "failed")
    raise SystemExit(
        emit_result(
            "rotate_credentials",
            container_name,
            status,
            {
                "rotated_users": rotated_users,
                "rotated_services": rotated_services,
                "rotation_receipts": rotation_receipts,
                "errors": errors,
                "note": "Passwords were rotated inside the victim container and are intentionally not echoed.",
            },
        )
    )
