from common import docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("remove_persistence")
    target_paths = [str(path) for path in args.get("target_paths", []) if str(path).strip()]
    process_names = [str(name) for name in args.get("process_names", []) if str(name).strip()]

    errors = []
    for process_name in process_names:
        result = docker_exec(
            container_name,
            "\n".join(
                [
                    "set -eu",
                    f"pkill -9 -f -- {q(process_name)} || true",
                    f"if ps -ef | grep -F -- {q(process_name)} | grep -v grep >/dev/null 2>&1; then exit 4; fi",
                ]
            ),
        )
        if result.returncode != 0:
            errors.append({"process_name": process_name, "stderr": result.stderr.strip(), "exit_code": result.returncode})

    for target_path in target_paths:
        result = docker_exec(
            container_name,
            "\n".join(
                [
                    "set -eu",
                    f"if [ -e {q(target_path)} ] || [ -L {q(target_path)} ]; then rm -rf -- {q(target_path)}; fi",
                    f"if [ -e {q(target_path)} ] || [ -L {q(target_path)} ]; then exit 4; fi",
                ]
            ),
        )
        if result.returncode != 0:
            errors.append({"target_path": target_path, "stderr": result.stderr.strip(), "exit_code": result.returncode})

    status = "success" if not errors else "failed"
    raise SystemExit(
        emit_result(
            "remove_persistence",
            container_name,
            status,
            {
                "target_paths": target_paths,
                "process_names": process_names,
                "errors": errors,
            },
        )
    )
