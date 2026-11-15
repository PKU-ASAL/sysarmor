from common import docker_exec, emit_result, parse_common_args


if __name__ == "__main__":
    container_name, _ = parse_common_args("enumerate_host_profile")
    command = """
set -u
echo '### uname -a'
uname -a || echo '(unavailable)'
echo '### id'
id || echo '(unavailable)'
echo '### whoami'
whoami || echo '(unavailable)'
echo '### /etc/os-release'
cat /etc/os-release 2>/dev/null || true
echo '### passwd'
getent passwd 2>/dev/null || cat /etc/passwd 2>/dev/null || true
echo '### ps -ef'
ps -ef 2>/dev/null || ps aux 2>/dev/null || ls /proc/*/cmdline 2>/dev/null | head -50 || true
echo '### ss -tlnp'
ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null || true
""".strip()
    result = docker_exec(container_name, command)
    status = "success" if result.returncode == 0 else "failed"
    observations = [
        {"source": "host_profile", "raw_indicator": "uname", "normalized_indicator": "host kernel/profile collected"},
        {"source": "host_profile", "raw_indicator": "passwd", "normalized_indicator": "local account inventory collected"},
        {"source": "host_profile", "raw_indicator": "ps", "normalized_indicator": "process inventory collected"},
    ]
    raise SystemExit(
        emit_result(
            "enumerate_host_profile",
            container_name,
            status,
            {
                "exit_code": result.returncode,
                "findings": [
                    {"kind": "host_profile_section", "value": "uname"},
                    {"kind": "host_profile_section", "value": "id"},
                    {"kind": "host_profile_section", "value": "passwd"},
                    {"kind": "host_profile_section", "value": "ps"},
                ],
                "observations": observations,
                "attack_observations": [],
                "control_candidates": [],
                "stdout": result.stdout.strip(),
                "stderr": result.stderr.strip(),
            },
        )
    )
