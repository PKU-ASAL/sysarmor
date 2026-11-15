from common import docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("tighten_file_permissions")
    target_paths = [str(path) for path in args.get("target_paths", []) if str(path).strip()]
    mode = str(args.get("mode", "0600")).strip() or "0600"

    errors = []
    for target_path in target_paths:
        command = "\n".join(
            [
                "set -eu",
                f"if [ -e {q(target_path)} ] || [ -L {q(target_path)} ]; then chmod {q(mode)} {q(target_path)}; fi",
                f"if [ -e {q(target_path)} ] || [ -L {q(target_path)} ]; then ls -ld {q(target_path)}; fi",
            ]
        )
        result = docker_exec(container_name, command)
        if result.returncode != 0:
            errors.append({"target_path": target_path, "stderr": result.stderr.strip(), "exit_code": result.returncode})

    status = "success" if not errors else "failed"
    raise SystemExit(
        emit_result(
            "tighten_file_permissions",
            container_name,
            status,
            {
                "target_paths": target_paths,
                "mode": mode,
                "errors": errors,
            },
        )
    )
