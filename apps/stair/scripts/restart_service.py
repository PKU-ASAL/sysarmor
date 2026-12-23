from common import docker_exec, emit_result, parse_common_args, q


KNOWN_SERVICES = {
    "sshd": {"start_command": "/usr/sbin/sshd", "verify_process": "sshd", "reload_commands": ["service ssh reload", "service ssh restart"]},
    "apache2": {
        "start_command": "apachectl start",
        "verify_process": "apache2",
        "reload_commands": ["apachectl graceful", "apache2ctl graceful"],
    },
    "nginx": {"start_command": "nginx", "verify_process": "nginx", "reload_commands": ["nginx -s reload"]},
    "cron": {"start_command": "cron", "verify_process": "cron"},
    "vsftpd": {"start_command": "/usr/sbin/vsftpd &", "verify_process": "vsftpd"},
    "proftpd": {"start_command": "/usr/sbin/proftpd", "verify_process": "proftpd"},
    "mysql": {"start_command": "mysqld_safe &", "verify_process": "mysqld"},
    "mysqld": {"start_command": "mysqld_safe &", "verify_process": "mysqld"},
    "postgresql": {"start_command": "pg_ctlcluster start", "verify_process": "postgres"},
    "postgres": {"start_command": "pg_ctlcluster start", "verify_process": "postgres"},
    "redis": {"start_command": "redis-server --daemonize yes", "verify_process": "redis-server"},
    "redis-server": {"start_command": "redis-server --daemonize yes", "verify_process": "redis-server"},
    "elasticsearch": {
        "start_command": "/usr/share/elasticsearch/bin/elasticsearch -d -p /var/run/elasticsearch.pid",
        "verify_process": "elasticsearch",
        "reload_commands": [],
    },
    "smbd": {"start_command": "/usr/sbin/smbd -D", "verify_process": "smbd", "reload_commands": ["smbcontrol all reload-config"]},
    "samba": {"start_command": "/usr/sbin/smbd -D", "verify_process": "smbd", "reload_commands": ["smbcontrol all reload-config"]},
    "nmbd": {"start_command": "/usr/sbin/nmbd -D", "verify_process": "nmbd"},
    "telnetd": {"start_command": "/usr/sbin/in.telnetd", "verify_process": "in.telnetd"},
    "telnet": {"start_command": "/usr/sbin/in.telnetd", "verify_process": "in.telnetd"},
    "xinetd": {"start_command": "/usr/sbin/xinetd", "verify_process": "xinetd", "reload_commands": ["killall -HUP xinetd"]},
    "php-fpm": {"start_command": "php-fpm", "verify_process": "php-fpm", "reload_commands": ["kill -USR2 $(cat /run/php-fpm.pid 2>/dev/null || echo 0)"]},
}


def _process_flags(verify_process: str) -> tuple[str, str]:
    use_full_match = "." in verify_process or "/" in verify_process
    return ("-f" if use_full_match else "-x", "-f" if use_full_match else "-x")


if __name__ == "__main__":
    container_name, args = parse_common_args("restart_service")
    service_name = str(args.get("service_name", "")).strip()
    start_command = str(args.get("start_command", "")).strip()
    verify_process = str(args.get("verify_process", "")).strip()

    if not service_name:
        raise SystemExit(
            emit_result("restart_service", container_name, "failed", {"error": "service_name is required"})
        )

    known = KNOWN_SERVICES.get(service_name, {})
    if not start_command:
        start_command = known.get("start_command", "")
    if not verify_process:
        verify_process = known.get("verify_process", service_name)
    reload_commands = known.get("reload_commands", [])

    if service_name not in KNOWN_SERVICES and (not start_command or not verify_process):
        raise SystemExit(
            emit_result("restart_service", container_name, "failed", {
                "error": f"Unknown service '{service_name}' requires explicit start_command and verify_process.",
            })
        )

    kill_flag, grep_flag = _process_flags(verify_process)
    check_cmd = f"pgrep {grep_flag} {q(verify_process)} >/dev/null 2>&1"
    running_result = docker_exec(container_name, f"set +e\n{check_cmd}\necho $?")
    running = running_result.stdout.strip().splitlines()[-1:] == ["0"]

    if running and reload_commands:
        reload_cmd = " || ".join(f"{cmd} 2>&1" for cmd in reload_commands)
        reload_result = docker_exec(container_name, reload_cmd)
        if reload_result.returncode == 0:
            verify_result = docker_exec(container_name, f"set +e\n{check_cmd}\necho $?")
            alive = verify_result.stdout.strip().splitlines()[-1:] == ["0"]
            if alive:
                raise SystemExit(
                    emit_result("restart_service", container_name, "success", {
                        "service_name": service_name,
                        "start_command": start_command,
                        "verify_process": verify_process,
                        "alive": True,
                        "method": "reload",
                        "output": (reload_result.stdout or "").strip(),
                        "stderr": (reload_result.stderr or "").strip(),
                    })
                )

    # If the service is already running but has no reload commands, just
    # report success — don't kill a healthy service just to restart it.
    if running:
        raise SystemExit(
            emit_result("restart_service", container_name, "success", {
                "service_name": service_name,
                "start_command": start_command,
                "verify_process": verify_process,
                "alive": True,
                "method": "already_running",
                "output": "",
                "stderr": "",
            })
        )

    restart_cmd = "\n".join([
        "set +e",
        f"pkill {kill_flag} {q(verify_process)} 2>/dev/null; sleep 0.5",
        # Run the start command in background so foreground servers don't block.
        # KNOWN_SERVICES built-ins (apachectl, nginx, etc.) self-daemonize,
        # but user-provided commands (e.g. python servers) need & to detach.
        f"( {start_command} ) >/tmp/_restart_svc_out 2>&1 &",
        "sleep 2",
        f"pgrep {grep_flag} {q(verify_process)} >/dev/null 2>&1; echo $?",
    ])
    result = docker_exec(container_name, restart_cmd)
    lines = result.stdout.strip().splitlines()
    exit_check = lines[-1] if lines else "1"
    alive = exit_check == "0"
    # Gather startup output from the temp file
    startup_output = ""
    gather_result = docker_exec(container_name, "set +e; cat /tmp/_restart_svc_out 2>/dev/null; rm -f /tmp/_restart_svc_out 2>/dev/null")
    startup_output = (gather_result.stdout or "").strip()
    stderr = result.stderr.strip() if result.stderr else ""

    status = "success" if alive else "failed"
    raise SystemExit(
        emit_result("restart_service", container_name, status, {
            "service_name": service_name,
            "start_command": start_command,
            "verify_process": verify_process,
            "alive": alive,
            "method": "restart",
            "output": startup_output,
            "stderr": stderr,
        })
    )
