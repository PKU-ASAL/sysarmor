from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


def _port_grep_pattern(focus_ports: list[str]) -> str:
    return "|".join(f":{port}([^0-9]|$)" for port in focus_ports if str(port).strip())


def _build_ss_command(include_listeners: bool, include_established: bool, focus_ports: list[str]) -> str:
    commands: list[str] = []
    if include_listeners:
        commands.append("ss -ltnp")
    if include_established:
        commands.append("ss -tnp state established")
    if not commands:
        commands.append("ss -tanp")

    combined = commands[0] if len(commands) == 1 else "{ " + "; ".join(commands) + "; }"
    if focus_ports:
        combined += f" | grep -E {q(_port_grep_pattern(focus_ports))} || true"
    return combined


def main() -> int:
    container_name, args = parse_common_args("collect_network_connections")
    include_listeners = bool(args.get("include_listeners", True))
    include_established = bool(args.get("include_established", True))
    focus_ports = [str(port).strip() for port in args.get("focus_ports", []) if str(port).strip()]

    command = _build_ss_command(include_listeners, include_established, focus_ports)
    result = docker_exec(container_name, command)
    status = "success" if result.returncode == 0 else "failed"
    return emit_result("collect_network_connections", container_name, status, {
        "include_listeners": include_listeners,
        "include_established": include_established,
        "focus_ports": focus_ports,
        "command": command,
        **command_result_dict(result),
    })


if __name__ == "__main__":
    raise SystemExit(main())
