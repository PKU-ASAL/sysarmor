import re

from common import command_result_dict, docker_exec, emit_result, parse_common_args


def _to_int_port(value) -> int | None:
    try:
        port = int(str(value).strip())
    except Exception:
        return None
    if 1 <= port <= 65535:
        return port
    return None


def _service_guess(cmd: str) -> str:
    lower = str(cmd or "").lower()
    if "apache2" in lower or "httpd" in lower:
        return "apache2"
    if "nginx" in lower:
        return "nginx"
    if "python" in lower and "http.server" in lower:
        return "python_http_server"
    if "php-fpm" in lower:
        return "php-fpm"
    if "node" in lower:
        return "node_http"
    if "gunicorn" in lower:
        return "gunicorn"
    return "unknown"


def _is_http_like(port: int, cmd: str) -> bool:
    cmd_lower = str(cmd or "").lower()
    if port in {80, 443, 8080, 8000, 3000, 5000}:
        return True
    return any(token in cmd_lower for token in ("apache", "httpd", "nginx", "http.server", "gunicorn", "uvicorn"))


def _parse_ss_listeners(raw: str, focus_ports: set[int]) -> list[dict]:
    bindings: list[dict] = []
    seen: set[tuple[int, int, str]] = set()
    for line in str(raw or "").splitlines():
        text = line.strip()
        if not text or "LISTEN" not in text:
            continue
        port_match = re.search(r":(\d+)\s", text)
        if not port_match:
            continue
        port = int(port_match.group(1))
        if focus_ports and port not in focus_ports:
            continue
        user_chunks = re.findall(r'"([^"]+)",pid=(\d+)', text)
        if user_chunks:
            for cmd_name, pid_str in user_chunks:
                pid = int(pid_str)
                marker = (port, pid, cmd_name)
                if marker in seen:
                    continue
                seen.add(marker)
                bindings.append({"port": port, "pid": pid, "cmd": cmd_name})
        else:
            pid_cmd = re.search(r"(\d+)/([^\s,]+)", text)
            if not pid_cmd:
                continue
            pid = int(pid_cmd.group(1))
            cmd_name = pid_cmd.group(2)
            marker = (port, pid, cmd_name)
            if marker in seen:
                continue
            seen.add(marker)
            bindings.append({"port": port, "pid": pid, "cmd": cmd_name})
    return bindings


def _parse_netstat_listeners(raw: str, focus_ports: set[int]) -> list[dict]:
    bindings: list[dict] = []
    seen: set[tuple[int, int, str]] = set()
    for line in str(raw or "").splitlines():
        text = line.strip()
        if not text or "LISTEN" not in text:
            continue
        cols = text.split()
        if len(cols) < 7:
            continue
        local_addr = cols[3]
        pid_prog = cols[6]
        port_match = re.search(r":(\d+)$", local_addr)
        pid_match = re.match(r"(\d+)/(.+)", pid_prog)
        if not port_match or not pid_match:
            continue
        port = int(port_match.group(1))
        if focus_ports and port not in focus_ports:
            continue
        pid = int(pid_match.group(1))
        cmd_name = pid_match.group(2)
        marker = (port, pid, cmd_name)
        if marker in seen:
            continue
        seen.add(marker)
        bindings.append({"port": port, "pid": pid, "cmd": cmd_name})
    return bindings


def _enrich_with_cmdline(container_name: str, bindings: list[dict]) -> list[dict]:
    enriched: list[dict] = []
    for item in bindings:
        port = int(item.get("port", 0))
        pid = int(item.get("pid", 0))
        cmd = str(item.get("cmd", "")).strip()
        cmdline = cmd
        if pid > 0:
            cmd_result = docker_exec(container_name, f"ps -p {pid} -o args= 2>/dev/null")
            candidate = str(cmd_result.stdout or "").strip()
            if candidate:
                cmdline = candidate
        service_guess = _service_guess(cmdline or cmd)
        enriched.append(
            {
                "port": port,
                "pid": pid,
                "cmd": cmdline or cmd,
                "service_guess": service_guess,
                "is_http": _is_http_like(port, cmdline or cmd),
            }
        )
    return enriched


if __name__ == "__main__":
    container_name, args = parse_common_args("detect_service_bindings")
    requested_ports = args.get("ports", [80])
    ports = []
    if isinstance(requested_ports, list):
        for item in requested_ports:
            port = _to_int_port(item)
            if port is not None and port not in ports:
                ports.append(port)
    if not ports:
        ports = [80]
    focus = set(ports)

    ss_result = docker_exec(container_name, "ss -ltnp 2>/dev/null")
    bindings = _parse_ss_listeners(ss_result.stdout, focus)
    parser_used = "ss"
    netstat_result = None
    if not bindings and ss_result.returncode != 0:
        netstat_result = docker_exec(container_name, "netstat -ltnp 2>/dev/null")
        bindings = _parse_netstat_listeners(netstat_result.stdout, focus)
        parser_used = "netstat"

    service_bindings = _enrich_with_cmdline(container_name, bindings)
    http_listener = None
    for binding in service_bindings:
        if int(binding.get("port", -1)) == 80 and bool(binding.get("is_http")):
            http_listener = binding
            break

    observations = [
        {
            "source": "listener_scan",
            "ports": ports,
            "service_bindings": service_bindings,
            "parser": parser_used,
        }
    ]
    control_candidates = []
    if http_listener and str(http_listener.get("service_guess", "")) not in {"apache2", "nginx"}:
        control_candidates.append(
            {
                "tool_capability": "reconcile_http_listener",
                "args": {"port": 80, "desired_service": "apache2", "kill_conflict": True},
                "rationale": "HTTP listener is not Apache while Apache-based hardening controls are pending.",
                "validates_against": ["http_port_conflict", str(http_listener.get("cmd", ""))],
            }
        )

    status = "success" if (ss_result.returncode == 0 or (netstat_result and netstat_result.returncode == 0)) else "failed"
    details = {
        "ports": ports,
        "service_bindings": service_bindings,
        "http_listener": http_listener,
        "observations": observations,
        "control_candidates": control_candidates,
        "scan": {
            "ss": command_result_dict(ss_result),
            "netstat": command_result_dict(netstat_result) if netstat_result else None,
            "parser": parser_used,
        },
    }
    raise SystemExit(emit_result("detect_service_bindings", container_name, status, details))
