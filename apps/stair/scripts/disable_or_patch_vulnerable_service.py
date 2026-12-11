from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("disable_or_patch_vulnerable_service")
    service_name = str(args.get("service_name", "")).strip()
    process_name = str(args.get("process_name", service_name)).strip()
    mitigation_mode = str(args.get("mitigation_mode", "disable")).strip() or "disable"
    patch_command = str(args.get("patch_command", "")).strip()
    hardening_paths = [str(path).strip() for path in args.get("hardening_paths", []) if str(path).strip()]
    verify_command = str(args.get("verify_command", "")).strip()

    if not service_name:
        raise SystemExit(emit_result("disable_or_patch_vulnerable_service", container_name, "failed", {"error": "service_name is required"}))

    applied = []
    errors = []
    if mitigation_mode == "patch" and patch_command:
        patch_result = docker_exec(container_name, patch_command)
        if patch_result.returncode == 0:
            applied.append({"patch_command": patch_command})
        else:
            errors.append({"action": "patch_command", **command_result_dict(patch_result)})

        if verify_command and not errors:
            verify_patch = docker_exec(container_name, verify_command)
            if verify_patch.returncode == 0:
                applied.append({"patch_verified": True, "verify_output": (verify_patch.stdout or "").strip()[:200]})
            else:
                errors.append({"action": "verify_patch", **command_result_dict(verify_patch)})
    else:
        stop_result = docker_exec(container_name, f"set +e\nSVC_PID=$(pgrep -f {q(process_name)} | head -1)\nif [ -n \"$SVC_PID\" ]; then kill $SVC_PID 2>/dev/null; fi")
        if stop_result.returncode == 0:
            applied.append({"stopped_process": process_name})
        else:
            errors.append({"action": "stop_process", **command_result_dict(stop_result)})

    for path in hardening_paths:
        chmod_result = docker_exec(container_name, f"set -eu\nif [ -e {q(path)} ]; then chmod 000 {q(path)}; fi")
        if chmod_result.returncode == 0:
            applied.append({"hardened_path": path})
        else:
            errors.append({"action": "harden_path", "path": path, **command_result_dict(chmod_result)})

    verify = docker_exec(container_name, f"set +e\nps -ef | grep -F -- {q(process_name)} | grep -v grep >/dev/null 2>&1; echo $?")
    running = (verify.stdout or "").strip().splitlines()[-1:] == ["0"]
    status = "success" if not errors and (mitigation_mode == "patch" or not running) else "failed"
    raise SystemExit(
        emit_result("disable_or_patch_vulnerable_service", container_name, status, {
            "service_name": service_name,
            "process_name": process_name,
            "mitigation_mode": mitigation_mode,
            "hardening_paths": hardening_paths,
            "applied": applied,
            "errors": errors,
            "verify": command_result_dict(verify),
        })
    )
