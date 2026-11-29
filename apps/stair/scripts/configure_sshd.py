from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


CONFIG_BACKUP_SUFFIX = ".llm4pb.bak"


def _validate_sshd(container_name: str):
    return docker_exec(container_name, "sshd -t 2>&1")


def _restart_sshd(container_name: str):
    return docker_exec(
        container_name,
        "set +e\n(service ssh reload 2>/dev/null || service ssh restart 2>/dev/null || /usr/sbin/sshd 2>/dev/null || sshd 2>/dev/null)\nsleep 0.3\npgrep -x sshd >/dev/null 2>&1; echo $?",
    )


if __name__ == "__main__":
    container_name, args = parse_common_args("configure_sshd")
    directives = args.get("directives", {})
    config_path = str(args.get("config_path", "/etc/ssh/sshd_config")).strip()
    backup_path = f"{config_path}{CONFIG_BACKUP_SUFFIX}"

    if not isinstance(directives, dict) or not directives:
        raise SystemExit(
            emit_result("configure_sshd", container_name, "failed", {"error": "directives must be a non-empty dict"})
        )

    errors = []
    applied = []
    backup_result = docker_exec(container_name, f"set -eu\ncp {q(config_path)} {q(backup_path)}")
    if backup_result.returncode != 0:
        raise SystemExit(
            emit_result("configure_sshd", container_name, "failed", {"backup": command_result_dict(backup_result)})
        )

    for key, value in directives.items():
        key, value = str(key).strip(), str(value).strip()
        command = "\n".join([
            "set -eu",
            f"CFG={q(config_path)}",
            f"KEY={q(key)}",
            f"VAL={q(value)}",
            'if grep -qE "^\\s*#?\\s*$KEY\\b" "$CFG" 2>/dev/null; then',
            '  sed -i "s/^\\s*#\\?\\s*$KEY\\b.*/$KEY $VAL/" "$CFG"',
            "else",
            '  printf \'\\n%s %s\\n\' "$KEY" "$VAL" >> "$CFG"',
            "fi",
        ])
        result = docker_exec(container_name, command)
        if result.returncode == 0:
            applied.append(f"{key} {value}")
        else:
            errors.append({"directive": key, **command_result_dict(result)})

    validation = _validate_sshd(container_name)
    if validation.returncode != 0 or errors:
        rollback = docker_exec(container_name, f"set -eu\ncp {q(backup_path)} {q(config_path)}")
        raise SystemExit(
            emit_result("configure_sshd", container_name, "failed", {
                "applied": applied,
                "errors": errors,
                "validation": command_result_dict(validation),
                "rollback": command_result_dict(rollback),
            })
        )

    restart = _restart_sshd(container_name)
    restart_lines = (restart.stdout or "").strip().splitlines()
    sshd_alive = restart_lines[-1] == "0" if restart_lines else False
    status = "success" if applied and sshd_alive else "failed"
    raise SystemExit(
        emit_result("configure_sshd", container_name, status, {
            "applied": applied,
            "errors": errors,
            "validation": command_result_dict(validation),
            "restart": command_result_dict(restart),
            "sshd_alive": sshd_alive,
            "backup_path": backup_path,
        })
    )
