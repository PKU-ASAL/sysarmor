from common import docker_exec, emit_result, parse_common_args, preserved_artifact_path, q


if __name__ == "__main__":
    container_name, args = parse_common_args("preserve_artifact_copy")
    artifact_paths = [str(path) for path in args.get("artifact_paths", []) if str(path).strip()]
    preservation_dir = str(args.get("preservation_dir", "/tmp/llm4playbook/preserved")).strip()

    copied = []
    missing = []
    errors = []

    for artifact_path in artifact_paths:
        destination_path = preserved_artifact_path(preservation_dir, artifact_path)
        command = "\n".join(
            [
                "set -eu",
                f"if [ -e {q(artifact_path)} ] || [ -L {q(artifact_path)} ]; then",
                f"  mkdir -p {q(destination_path.rsplit('/', 1)[0] if '/' in destination_path else preservation_dir)}",
                f"  if [ -d {q(artifact_path)} ]; then",
                f"    cp -rp {q(artifact_path)} {q(destination_path)}",
                f"  else",
                f"    cp -p {q(artifact_path)} {q(destination_path)}",
                f"  fi",
                "else",
                "  exit 3",
                "fi",
            ]
        )
        result = docker_exec(container_name, command)
        if result.returncode == 0:
            copied.append({"source": artifact_path, "destination": destination_path})
        elif result.returncode == 3:
            missing.append(artifact_path)
        else:
            errors.append(
                {
                    "source": artifact_path,
                    "destination": destination_path,
                    "stderr": result.stderr.strip(),
                    "exit_code": result.returncode,
                }
            )

    status = "success" if copied and not errors else "failed"
    raise SystemExit(
        emit_result(
            "preserve_artifact_copy",
            container_name,
            status,
            {
                "copied": copied,
                "missing": missing,
                "errors": errors,
                "preservation_dir": preservation_dir,
            },
        )
    )
