from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("terminate_user_sessions")
    target_users = [str(u).strip() for u in args.get("target_users", []) if str(u).strip()]
    lock_accounts = bool(args.get("lock_accounts", False))
    cleanup_paths = [str(p).strip() for p in args.get("cleanup_paths", []) if str(p).strip()]
    kill_user_processes = bool(args.get("kill_user_processes", True))

    if not target_users:
        raise SystemExit(
            emit_result("terminate_user_sessions", container_name, "failed", {"error": "target_users is required"})
        )

    applied = []
    errors = []

    for user in target_users:
        if kill_user_processes:
            kill_cmd = "\n".join([
                "set +e",
                f"pkill -9 -u {q(user)} 2>/dev/null || true",
                "sleep 0.5",
                f"REMAINING=$(ps -u {q(user)} -o pid= 2>/dev/null | wc -l)",
                "echo $REMAINING",
            ])
            kill_result = docker_exec(container_name, kill_cmd)
            remaining = (kill_result.stdout or "").strip().splitlines()[-1:] or ["0"]
            if int(remaining[0] if remaining[0].isdigit() else "0") == 0:
                applied.append(f"killed_processes:{user}")
            else:
                errors.append({"action": "kill_processes", "user": user, "remaining": remaining[0], **command_result_dict(kill_result)})

        if lock_accounts:
            lock_result = docker_exec(container_name, f"set -eu\npasswd -l {q(user)} 2>/dev/null && usermod --expiredate 1 {q(user)} 2>/dev/null || passwd -l {q(user)}")
            if lock_result.returncode == 0:
                applied.append(f"locked_account:{user}")
            else:
                errors.append({"action": "lock_account", "user": user, **command_result_dict(lock_result)})

    for path in cleanup_paths:
        rm_result = docker_exec(
            container_name,
            f"set -eu\nif [ -e {q(path)} ] || [ -L {q(path)} ]; then rm -rf -- {q(path)}; fi",
        )
        if rm_result.returncode == 0:
            applied.append(f"cleanup:{path}")
        else:
            errors.append({"action": "cleanup_path", "path": path, **command_result_dict(rm_result)})

    verify_cmd = "\n".join([
        "set +e",
        *[f"echo '{user}:' $(ps -u {q(user)} -o pid= 2>/dev/null | wc -l) 'processes'" for user in target_users],
        "who 2>/dev/null || true",
    ])
    verify_result = docker_exec(container_name, verify_cmd)

    status = "success" if applied and not errors else "failed"
    raise SystemExit(
        emit_result("terminate_user_sessions", container_name, status, {
            "target_users": target_users,
            "lock_accounts": lock_accounts,
            "kill_user_processes": kill_user_processes,
            "cleanup_paths": cleanup_paths,
            "applied": applied,
            "errors": errors,
            "verification": command_result_dict(verify_result),
        })
    )
