from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


KNOWN_WEB_SERVICES = {
    "apache2": {
        "start_commands": [
            "apachectl -t 2>&1",
            "apachectl graceful 2>&1 || apache2ctl graceful 2>&1 || apachectl start 2>&1 || apache2ctl start 2>&1",
        ],
    },
    "nginx": {
        "start_commands": [
            "nginx -t 2>&1",
            "nginx -s reload 2>&1 || nginx 2>&1",
        ],
    },
}


def _to_int_port(value) -> int:
    try:
        port = int(str(value).strip())
    except Exception:
        return 80
    if 1 <= port <= 65535:
        return port
    return 80


def _service_guess(cmd: str) -> str:
    lower = str(cmd or "").lower()
    if "apache2" in lower or "httpd" in lower:
        return "apache2"
    if "nginx" in lower:
        return "nginx"
    if "python" in lower and "http.server" in lower:
        return "python_http_server"
    if "gunicorn" in lower:
        return "gunicorn"
    if "uvicorn" in lower:
        return "uvicorn"
    return "unknown"


def _collect_listener(container_name: str, port: int) -> list[dict]:
    result = docker_exec(container_name, "ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null")
    listeners: list[dict] = []
    if result.returncode != 0:
        return listeners
    lines = str(result.stdout or "").splitlines()
    for line in lines:
        text = line.strip()
        if not text or "LISTEN" not in text:
            continue
        if f":{port} " not in text and not text.endswith(f":{port}"):
            continue
        pid = 0
        cmd = ""
        if 'pid=' in text:
            # ss users:(("python3",pid=123,fd=3))
            parts = text.split('users:(')
            if len(parts) > 1:
                user_part = parts[1]
                first = user_part.split(")")[0]
                if "," in first:
                    tokens = first.replace('"', "").split(",")
                    if tokens:
                        cmd = tokens[0].strip("(").strip()
                    for token in tokens:
                        if token.startswith("pid="):
                            try:
                                pid = int(token.split("=", 1)[1])
                            except Exception:
                                pid = 0
        if not pid or not cmd:
            cols = text.split()
            if len(cols) >= 7 and "/" in cols[6]:
                pid_prog = cols[6]
                pid_str, _, prog = pid_prog.partition("/")
                try:
                    pid = int(pid_str)
                except Exception:
                    pid = 0
                cmd = prog
        cmdline = cmd
        if pid > 0:
            cmd_result = docker_exec(container_name, f"ps -p {pid} -o args= 2>/dev/null")
            maybe = str(cmd_result.stdout or "").strip()
            if maybe:
                cmdline = maybe
        listeners.append(
            {
                "port": port,
                "pid": pid,
                "cmd": cmdline or cmd,
                "service_guess": _service_guess(cmdline or cmd),
                "is_http": True,
            }
        )
    return listeners


def _start_service(container_name: str, desired_service: str) -> tuple[bool, list[dict]]:
    commands = KNOWN_WEB_SERVICES.get(desired_service, {}).get("start_commands", [])
    if not commands:
        return False, [{"action": "start_service", "stderr": f"Unsupported desired_service: {desired_service}"}]

    records: list[dict] = []
    for cmd in commands:
        result = docker_exec(container_name, cmd)
        records.append({"command": cmd, **command_result_dict(result)})
        if result.returncode != 0:
            return False, records
    return True, records


def _http_probe(container_name: str, port: int) -> dict:
    probe = docker_exec(
        container_name,
        f"CODE=$(curl -sS -o /tmp/llm4pb_http_probe.out -w '%{{http_code}}' http://127.0.0.1:{port}/ 2>/tmp/llm4pb_http_probe.err); "
        "RC=$?; echo \"$CODE\"; echo \"$RC\"",
    )
    lines = str(probe.stdout or "").strip().splitlines()
    status_code = lines[0].strip() if lines else ""
    curl_rc = lines[1].strip() if len(lines) > 1 else "1"
    probe_ok = status_code.isdigit() and status_code != "000" and curl_rc == "0"
    return {
        "http_status": status_code,
        "curl_rc": curl_rc,
        "probe_ok": probe_ok,
        "probe_stdout": (probe.stdout or "").strip(),
        "probe_stderr": (probe.stderr or "").strip(),
    }


if __name__ == "__main__":
    container_name, args = parse_common_args("reconcile_http_listener")
    port = _to_int_port(args.get("port", 80))
    desired_service = str(args.get("desired_service", "apache2") or "apache2").strip() or "apache2"
    kill_conflict = bool(args.get("kill_conflict", True))

    listener_before = _collect_listener(container_name, port)
    conflicts = [item for item in listener_before if str(item.get("service_guess", "")) != desired_service]
    killed_conflicts = []
    errors = []
    failure_class = ""

    if conflicts and not kill_conflict:
        failure_class = "http_port_conflict"
        errors.append(
            {
                "action": "port_conflict",
                "failure_class": failure_class,
                "reason": f"Port {port} listener conflicts with desired service {desired_service}.",
                "conflicts": conflicts,
                "suggested_next_actions": [
                    "Run reconcile_http_listener with kill_conflict=true.",
                    "Run detect_service_bindings first to confirm current listener ownership.",
                ],
            }
        )
    elif conflicts and kill_conflict:
        for item in conflicts:
            pid = int(item.get("pid", 0))
            if pid <= 0:
                continue
            kill_result = docker_exec(container_name, f"kill -9 {q(pid)} 2>/dev/null || true")
            killed_conflicts.append(
                {
                    "pid": pid,
                    "cmd": item.get("cmd", ""),
                    "service_guess": item.get("service_guess", ""),
                    **command_result_dict(kill_result),
                }
            )

    start_ok = False
    start_records = []
    if not errors:
        start_ok, start_records = _start_service(container_name, desired_service)
        if not start_ok:
            failure_class = "service_start_failed"
            errors.append(
                {
                    "action": "start_service",
                    "failure_class": failure_class,
                    "reason": f"Failed to start desired service {desired_service}.",
                    "records": start_records,
                    "suggested_next_actions": [
                        f"Check {desired_service} config syntax and startup logs.",
                        "Re-run detect_service_bindings to verify which process is currently bound.",
                    ],
                }
            )

    listener_after = _collect_listener(container_name, port)
    desired_present = any(str(item.get("service_guess", "")) == desired_service for item in listener_after)
    if not desired_present and listener_after and not errors:
        failure_class = "http_port_conflict"
        errors.append(
            {
                "action": "verify_listener",
                "failure_class": failure_class,
                "reason": f"Port {port} is still held by non-{desired_service} listener.",
                "listeners": listener_after,
                "suggested_next_actions": [
                    "Kill conflicting listener and retry reconcile_http_listener.",
                    "If conflict keeps returning, disable conflict service supervisor before restarting desired service.",
                ],
            }
        )

    verification = _http_probe(container_name, port)
    if desired_present and not verification.get("probe_ok", False) and not errors:
        failure_class = "http_probe_failed"
        errors.append(
            {
                "action": "http_probe",
                "failure_class": failure_class,
                "reason": f"HTTP probe on port {port} failed after listener reconcile.",
                "verification": verification,
                "suggested_next_actions": [
                    "Run validate_clean_state for continuity markers before redeploying controls.",
                    "Check web app/runtime logs for app-level startup failures.",
                ],
            }
        )

    status = "success" if desired_present and verification.get("probe_ok", False) and not errors else "failed"
    control_candidates = []
    if status == "success" and desired_service == "apache2":
        control_candidates.append(
            {
                "tool_capability": "deploy_web_access_control",
                "args": {
                    "deny_php_dirs": [],
                    "block_query_patterns": [],
                    "test_query_strings": [],
                    "validates_against": [f"http_listener:{desired_service}:{port}"],
                },
                "rationale": "Web control plane reconciled; Apache-based hardening can now be applied.",
                "validates_against": [f"http_listener:{desired_service}:{port}"],
            }
        )

    details = {
        "listener_before": listener_before,
        "listener_after": listener_after,
        "killed_conflicts": killed_conflicts,
        "desired_service": desired_service,
        "port": port,
        "verification": verification,
        "start_records": start_records,
        "failure_class": failure_class,
        "failed_controls": errors,
        "control_candidates": control_candidates,
    }
    raise SystemExit(emit_result("reconcile_http_listener", container_name, status, details))
