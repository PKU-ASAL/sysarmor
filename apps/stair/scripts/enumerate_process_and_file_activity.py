from common import docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("enumerate_process_and_file_activity")
    focus_paths = [str(path) for path in args.get("focus_paths", []) if str(path).strip()]
    focus_process_names = [str(name) for name in args.get("focus_process_names", []) if str(name).strip()]
    focus_users = [str(user) for user in args.get("focus_users", []) if str(user).strip()]

    shell_lines = ["set -eu", "echo '### ps -ef'", "ps -ef"]
    for process_name in focus_process_names:
        shell_lines.extend(
            [
                f"echo '### process filter: {process_name}'",
                f"ps -ef | grep -F -- {q(process_name)} | grep -v grep || true",
            ]
        )
    for user_name in focus_users:
        shell_lines.extend(
            [
                f"echo '### user filter: {user_name}'",
                f"ps -ef | grep -F -- {q(user_name)} | grep -v grep || true",
            ]
        )
    for path in focus_paths:
        shell_lines.extend(
            [
                f"echo '### path: {path}'",
                f"if [ -e {q(path)} ] || [ -L {q(path)} ]; then ls -ld {q(path)}; else echo 'MISSING {path}'; fi",
            ]
        )

    result = docker_exec(container_name, "\n".join(shell_lines))
    status = "success" if result.returncode == 0 else "failed"
    findings = []
    observations = []
    attack_observations = []
    control_candidates = []
    for process_name in focus_process_names:
        if process_name in result.stdout:
            findings.append({"kind": "process", "value": process_name})
            observations.append({"source": "process", "raw_indicator": process_name, "normalized_indicator": process_name})
    for user_name in focus_users:
        if user_name in result.stdout:
            findings.append({"kind": "user", "value": user_name})
            observations.append({"source": "user", "raw_indicator": user_name, "normalized_indicator": user_name})
    for path in focus_paths:
        if f"MISSING {path}" not in result.stdout:
            findings.append({"kind": "path", "value": path})
            observations.append({"source": "filesystem", "raw_indicator": path, "normalized_indicator": path})
            lower = path.lower()
            if any(token in lower for token in ("shell", "backdoor", "loot", "payload", "upload")):
                attack_observations.append(
                    {
                        "technique": "filesystem_artifact",
                        "entrypoint": path,
                        "target": path,
                        "raw_indicator": path,
                        "normalized_indicator": path,
                        "source_artifact": "filesystem",
                        "confidence": "medium",
                    }
                )
                control_candidates.append(
                    {
                        "tool_capability": "validate_clean_state",
                        "args": {"must_absent_paths": [path]},
                        "rationale": "Suspicious filesystem artifact observed during process/file enumeration.",
                        "validates_against": [path],
                    }
                )
    raise SystemExit(
        emit_result(
            "enumerate_process_and_file_activity",
            container_name,
            status,
            {
                "exit_code": result.returncode,
                "findings": findings,
                "focus_paths": focus_paths,
                "focus_process_names": focus_process_names,
                "focus_users": focus_users,
                "observations": observations,
                "attack_observations": attack_observations,
                "control_candidates": control_candidates,
                "stdout": result.stdout.strip(),
                "stderr": result.stderr.strip(),
            },
        )
    )
