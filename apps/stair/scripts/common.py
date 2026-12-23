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


def host_exec(shell_command: str, timeout: int = DEFAULT_TIMEOUT) -> subprocess.CompletedProcess:
    """Run a command directly on the host. Network-class capabilities must
    act on the host netfilter (DOCKER-USER), not inside the target container:
    victim images carry no iptables and rules inside a compromised container
    are attacker-removable."""
    return subprocess.run(
        ["bash", "-c", shell_command],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


LLM4PB_HOST_PREFIX = "LLM4PB-HOST-"


def container_ip(container_name: str) -> str:
    result = host_exec(
        f"docker inspect {q(container_name)} --format "
        "'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'"
    )
    return (result.stdout or "").strip()


def container_gateway_ip(container_name: str) -> str:
    """Bridge gateway = host-side management/SLA path (IR guard)."""
    result = host_exec(
        f"docker inspect {q(container_name)} --format "
        "'{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}'"
    )
    return (result.stdout or "").strip()


def llm4pb_host_chain(container_name: str, purpose: str, exec_fn=None) -> str:
    """Per-container host chain name; iptables limits names to 29 chars."""
    exec_fn = exec_fn or host_exec
    result = exec_fn(f"docker inspect {q(container_name)} --format '{{{{.Id}}}}'")
    short_id = (result.stdout or "").strip()[:8]
    return f"{LLM4PB_HOST_PREFIX}{purpose}-{short_id}"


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
