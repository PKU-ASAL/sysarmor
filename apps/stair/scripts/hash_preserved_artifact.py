from common import docker_exec, emit_result, parse_common_args, preserved_artifact_path, q


if __name__ == "__main__":
    container_name, args = parse_common_args("hash_preserved_artifact")
    artifact_paths = [str(path) for path in args.get("artifact_paths", []) if str(path).strip()]
    algorithms = [str(algorithm) for algorithm in args.get("algorithms", []) if str(algorithm).strip()]
    preservation_dir = str(args.get("preservation_dir", "/tmp/llm4playbook/preserved")).strip()

    hashes = []
    missing = []
    errors = []

    for artifact_path in artifact_paths:
        preserved_path = preserved_artifact_path(preservation_dir, artifact_path)
        command = "\n".join(
            [
                "set -eu",
                f"TARGET={q(preserved_path)}",
                f"if [ ! -e \"$TARGET\" ] && [ ! -L \"$TARGET\" ]; then TARGET={q(artifact_path)}; fi",
                "if [ ! -e \"$TARGET\" ] && [ ! -L \"$TARGET\" ]; then exit 3; fi",
                "if [ -d \"$TARGET\" ]; then",
                "  echo \"### DIRECTORY $TARGET\"",
                "  find \"$TARGET\" -type f | sort | while IFS= read -r f; do",
                "    echo \"### TARGET $f\"",
                "    if command -v sha256sum >/dev/null 2>&1; then sha256sum \"$f\"; fi",
                "    if command -v md5sum >/dev/null 2>&1; then md5sum \"$f\"; fi",
                "  done",
                "else",
                "  echo \"### TARGET $TARGET\"",
                "  if command -v sha256sum >/dev/null 2>&1; then sha256sum \"$TARGET\"; fi",
                "  if command -v md5sum >/dev/null 2>&1; then md5sum \"$TARGET\"; fi",
                "fi",
            ]
        )
        result = docker_exec(container_name, command)
        if result.returncode == 0:
            hashes.append({"artifact_path": artifact_path, "stdout": result.stdout.strip()})
        elif result.returncode == 3:
            missing.append(artifact_path)
        else:
            errors.append({"artifact_path": artifact_path, "stderr": result.stderr.strip(), "exit_code": result.returncode})

    status = "success" if hashes and not errors else "failed"
    raise SystemExit(
        emit_result(
            "hash_preserved_artifact",
            container_name,
            status,
            {
                "algorithms": algorithms,
                "hashes": hashes,
                "missing": missing,
                "errors": errors,
            },
        )
    )
