from common import docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("validate_clean_state")
    must_absent_paths = [str(path) for path in args.get("must_absent_paths", []) if str(path).strip()]
    must_absent_processes = [str(name) for name in args.get("must_absent_processes", []) if str(name).strip()]
    must_present_users = [str(user) for user in args.get("must_present_users", []) if str(user).strip()]
    must_present_paths = [str(path) for path in args.get("must_present_paths", []) if str(path).strip()]
    must_present_processes = [str(name) for name in args.get("must_present_processes", []) if str(name).strip()]
    must_contain_strings = [
        item for item in args.get("must_contain_strings", [])
        if isinstance(item, dict) and str(item.get("path", "")).strip() and str(item.get("substring", "")).strip()
    ]

    command_parts = ["set -eu"]
    for path in must_absent_paths:
        command_parts.append(f"if [ -e {q(path)} ] || [ -L {q(path)} ]; then echo 'PRESENT {path}'; exit 4; fi")
    for process_name in must_absent_processes:
        command_parts.append(
            f"if ps -ef | grep -F -- {q(process_name)} | grep -v grep >/dev/null 2>&1; then echo 'RUNNING {process_name}'; exit 5; fi"
        )
    for user_name in must_present_users:
        command_parts.append(f"if ! getent passwd {q(user_name)} >/dev/null 2>&1; then echo 'MISSING_USER {user_name}'; exit 6; fi")
    for path in must_present_paths:
        command_parts.append(f"if [ ! -e {q(path)} ] && [ ! -L {q(path)} ]; then echo 'MISSING_PATH {path}'; exit 7; fi")
    for process_name in must_present_processes:
        command_parts.append(
            f"if ! ps -ef | grep -F -- {q(process_name)} | grep -v grep >/dev/null 2>&1; then echo 'NOT_RUNNING {process_name}'; exit 8; fi"
        )
    for item in must_contain_strings:
        path = str(item.get("path", "")).strip()
        substring = str(item.get("substring", "")).strip()
        command_parts.append(f"if [ ! -e {q(path)} ]; then echo 'MISSING_CONTENT_PATH {path}'; exit 9; fi")
        command_parts.append(
            f"if ! grep -F -- {q(substring)} {q(path)} >/dev/null 2>&1; then echo 'MISSING_SUBSTRING {path} :: {substring}'; exit 10; fi"
        )
    command_parts.append("echo 'Validation checks passed.'")

    result = docker_exec(container_name, "\n".join(command_parts))
    status = "success" if result.returncode == 0 else "failed"
    raise SystemExit(
        emit_result(
            "validate_clean_state",
            container_name,
            status,
            {
                "exit_code": result.returncode,
                "must_absent_paths": must_absent_paths,
                "must_absent_processes": must_absent_processes,
                "must_present_users": must_present_users,
                "must_present_paths": must_present_paths,
                "must_present_processes": must_present_processes,
                "must_contain_strings": must_contain_strings,
                "stdout": result.stdout.strip(),
                "stderr": result.stderr.strip(),
            },
        )
    )
