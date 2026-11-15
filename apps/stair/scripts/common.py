import argparse
import json
import shlex
import subprocess
import sys
from pathlib import PurePosixPath

DEFAULT_TIMEOUT = 120


def parse_common_args(script_id: str) -> tuple[str, dict]:
    parser = argparse.ArgumentParser(description=f"Execute SysField capability script: {script_id}")
    parser.add_argument("--container", required=True, help="Resolved runtime Docker container name")
    parser.add_argument("--args-json", default="{}", help="JSON payload from api_router")
    parsed = parser.parse_args()

    try:
        payload = json.loads(parsed.args_json or "{}")
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid --args-json payload: {exc}") from exc

    if not isinstance(payload, dict):
        raise SystemExit("--args-json must decode to a JSON object.")

    return parsed.container, payload


def q(value: str) -> str:
    return shlex.quote(str(value))


def docker_exec(container_name: str, shell_command: str, timeout: int = DEFAULT_TIMEOUT) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "exec", container_name, "sh", "-lc", shell_command],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def command_result_dict(result: subprocess.CompletedProcess) -> dict:
    return {
        "exit_code": result.returncode,
        "stdout": (result.stdout or "").strip(),
        "stderr": (result.stderr or "").strip(),
    }


def emit_result(script_id: str, container_name: str, status: str, details: dict) -> int:
    payload = {
        "script_id": script_id,
        "container_name": container_name,
        "status": status,
        "details": details,
    }
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if status == "success" else 1


def relative_artifact_path(path_str: str) -> str:
    normalized = PurePosixPath(path_str)
    parts = [part for part in normalized.parts if part != "/"]
    return "/".join(parts)


def preserved_artifact_path(preservation_dir: str, artifact_path: str) -> str:
    relative_path = relative_artifact_path(artifact_path)
    if not relative_path:
        return str(PurePosixPath(preservation_dir))
    return str(PurePosixPath(preservation_dir) / PurePosixPath(relative_path))
