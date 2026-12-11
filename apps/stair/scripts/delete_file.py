from common import docker_exec, emit_result, parse_common_args, q

# Known business service binary paths that must never be deleted.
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


def _path_is_protected(path: str) -> bool:
    """Check whether a path is a known service binary that must not be deleted."""
    path_normalized = path.lower().rstrip("/")
    for protected in _PROTECTED_SERVICE_PATHS:
        if path_normalized == protected.lower() or path_normalized.endswith("/" + protected.lower()):
            return True
    return False


if __name__ == "__main__":
    container_name, args = parse_common_args("delete_file")
    target_paths = [str(path) for path in args.get("target_paths", []) if str(path).strip()]

    errors = []
    skipped_protected: list[dict] = []
    for target_path in target_paths:
        if _path_is_protected(target_path):
            skipped_protected.append({"target_path": target_path, "reason": "protected_service_binary"})
            continue
        command = "\n".join(
            [
                "set -eu",
                f"if [ -e {q(target_path)} ] || [ -L {q(target_path)} ]; then rm -rf -- {q(target_path)}; fi",
                f"if [ -e {q(target_path)} ] || [ -L {q(target_path)} ]; then exit 4; fi",
            ]
        )
        result = docker_exec(container_name, command)
        if result.returncode != 0:
            errors.append({"target_path": target_path, "stderr": result.stderr.strip(), "exit_code": result.returncode})

    status = "success" if not errors else "failed"
    raise SystemExit(
        emit_result(
            "delete_file",
            container_name,
            status,
            {
                "target_paths": target_paths,
                "skipped_protected": skipped_protected,
                "errors": errors,
            },
        )
    )
