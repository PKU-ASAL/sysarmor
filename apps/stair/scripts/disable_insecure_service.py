from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("disable_insecure_service")
    service_name = str(args.get("service_name", "")).strip()
    process_name = str(args.get("process_name", service_name)).strip()
    disable_command = str(args.get("disable_command", "")).strip()

    if not service_name:
        raise SystemExit(emit_result("disable_insecure_service", container_name, "failed", {"error": "service_name is required"}))

    if not disable_command:
        disable_command = f"SVC_PID=$(pgrep -f {q(process_name)} | head -1); if [ -n \"$SVC_PID\" ]; then kill $SVC_PID 2>/dev/null; fi"

    result = docker_exec(
        container_name,
        "\n".join([
            "set +e",
            disable_command,
            f"ps -ef | grep -F -- {q(process_name)} | grep -v grep >/dev/null 2>&1; echo $?",
        ]),
    )
    lines = (result.stdout or "").strip().splitlines()
    still_running = lines[-1:] == ["0"]
    status = "success" if not still_running else "failed"
    raise SystemExit(
        emit_result("disable_insecure_service", container_name, status, {
            "service_name": service_name,
            "process_name": process_name,
            "disable_command": disable_command,
            "still_running": still_running,
            "stdout": "\n".join(lines[:-1]) if len(lines) > 1 else "",
            "stderr": (result.stderr or "").strip(),
            "exit_code": result.returncode,
        })
    )
