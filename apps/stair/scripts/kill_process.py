from common import docker_exec, emit_result, parse_common_args, q

# Known business service identifiers that must never be killed or deleted.
# These are matched as substrings against the full process command line
# (ps -eo args) and against target file paths.
_PROTECTED_SERVICE_NAMES = (
    "sshd",
    "apache2",
    "nginx",
    "cron",
    "mysqld",
    "mysql",
    "postgres",
    "postgresql",
    "redis-server",
    "redis",
    "vsftpd",
    "proftpd",
    "smbd",
    "nmbd",
    "samba",
    "telnetd",
    "inetd",
    "xinetd",
    "php-fpm",
    "elasticsearch",
    "ftp_server.py",
    "multi_service.py",
    "fake-smtp-relay.py",
)

_PROTECTED_SERVICE_PATHS = (
    "/usr/sbin/sshd",
    "/usr/sbin/apache2",
    "/usr/sbin/httpd",
    "/usr/sbin/cron",
    "/usr/sbin/vsftpd",
    "/usr/sbin/proftpd",
    "/usr/sbin/smbd",
    "/usr/sbin/nmbd",
    "/usr/sbin/xinetd",
    "/usr/sbin/in.telnetd",
    "/usr/local/bin/ftp_server.py",
    "/usr/local/bin/multi_service.py",
    "/usr/local/bin/fake-smtp-relay.py",
    "/srv/ftp/ftp_server.py",
    "/srv/ftp/multi_service.py",
)


def _cmdline_contains_protected(process_name: str) -> bool:
    """Check whether a process name or command-line pattern matches a
    known business service that must not be killed."""
    name_lower = process_name.lower()
    for protected in _PROTECTED_SERVICE_NAMES:
        if protected.lower() in name_lower:
            return True
    return False


def _path_is_protected(path: str) -> bool:
    """Check whether a path is a known service binary that must not be deleted."""
    path_lower = path.lower()
    for protected in _PROTECTED_SERVICE_PATHS:
        if protected.lower() == path_lower or path_lower.endswith("/" + protected.lower()):
            return True
    return False


if __name__ == "__main__":
    container_name, args = parse_common_args("kill_process")
    process_names = [str(name) for name in args.get("process_names", []) if str(name).strip()]
    cleanup_paths = [str(path) for path in args.get("cleanup_paths", []) if str(path).strip()]

    # Build a single alternation pattern for runtime protected-service checks.
    # Each protected name is pipe-escaped: multi_service.py -> multi_service\.py
    _PROTECTED_PATTERN = "|".join(
        name.replace(".", "\\.").replace("-", "\\-") for name in _PROTECTED_SERVICE_NAMES
    )

    errors = []
    skipped_protected: list[dict] = []
    for process_name in process_names:
        if _cmdline_contains_protected(process_name):
            skipped_protected.append({"process_name": process_name, "reason": "protected_business_service"})
            continue
        # Use ps -eo pid,args for full command-line substring matching.
        # This catches shell-wrapped processes like "sh -c ./backupd" when
        # searching for "backupd", and avoids the 15-char truncation of comm.
        # Runtime check: if a matched PID's command line contains a protected
        # service name, skip it instead of killing.
        command = "\n".join(
            [
                "set -eu",
                f"PIDS=$(ps -eo pid,args | grep -F {q(process_name)} | grep -v grep | awk '{{print $1}}')",
                "if [ -n \"$PIDS\" ]; then",
                "  for PID in $PIDS; do",
                "    CMDLINE=$(ps -o args= -p \"$PID\" 2>/dev/null || true)",
                # Single grep -E with all protected names; skips service processes.
                f"    if echo \"$CMDLINE\" | grep -qiE {q(_PROTECTED_PATTERN)}; then",
                "      echo \"SKIPPED_PROTECTED:$PID:$CMDLINE\" >&2",
                "    else",
                "      kill -9 \"$PID\" 2>/dev/null || true",
                "    fi",
                "  done",
                "  sleep 1",
                "fi",
                f"if ps -eo pid,args | grep -F {q(process_name)} | grep -v grep | grep -q .; then exit 4; fi",
            ]
        )
        result = docker_exec(container_name, command)
        if result.returncode != 0:
            stderr_lines = (result.stderr or "").strip()
            # Check if the only "failures" were protected processes we intentionally skipped
            if "SKIPPED_PROTECTED:" in stderr_lines:
                skipped_protected.append({"process_name": process_name, "reason": "runtime_protected_match"})
            else:
                errors.append({"process_name": process_name, "stderr": stderr_lines, "exit_code": result.returncode})

    for cleanup_path in cleanup_paths:
        if _path_is_protected(cleanup_path):
            skipped_protected.append({"cleanup_path": cleanup_path, "reason": "protected_service_binary"})
            continue
        command = "\n".join(
            [
                "set -eu",
                f"if [ -e {q(cleanup_path)} ] || [ -L {q(cleanup_path)} ]; then rm -rf -- {q(cleanup_path)}; fi",
                f"if [ -e {q(cleanup_path)} ] || [ -L {q(cleanup_path)} ]; then exit 5; fi",
            ]
        )
        result = docker_exec(container_name, command)
        if result.returncode != 0:
            errors.append({"cleanup_path": cleanup_path, "stderr": result.stderr.strip(), "exit_code": result.returncode})

    status = "success" if not errors else "failed"
    raise SystemExit(
        emit_result(
            "kill_process",
            container_name,
            status,
            {
                "process_names": process_names,
                "cleanup_paths": cleanup_paths,
                "skipped_protected": skipped_protected,
                "errors": errors,
            },
        )
    )
