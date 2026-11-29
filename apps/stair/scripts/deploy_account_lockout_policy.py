from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


DEFAULT_PAM_FILES = ["/etc/pam.d/common-auth", "/etc/pam.d/sshd"]


def _check_pam_module_available(container_name: str) -> tuple[bool, str]:
    """Check if pam_faillock.so is available; fall back to pam_tally2 if not."""
    check = docker_exec(container_name, "set +e\nfind /lib /lib64 /usr/lib /usr/lib64 -name 'pam_faillock.so' 2>/dev/null | head -1")
    if check.stdout.strip():
        return True, "pam_faillock"
    check2 = docker_exec(container_name, "set +e\nfind /lib /lib64 /usr/lib /usr/lib64 -name 'pam_tally2.so' 2>/dev/null | head -1")
    if check2.stdout.strip():
        return True, "pam_tally2"
    return False, "none"


def _ensure_faillock_rule(container_name: str, pam_file: str, deny: int, unlock_time: int):
    snippet = f"auth required pam_faillock.so preauth silent deny={deny} unlock_time={unlock_time}"
    command = "\n".join([
        "set -eu",
        f"FILE={q(pam_file)}",
        'if [ ! -f "$FILE" ]; then exit 3; fi',
        f"grep -F -- {q(snippet)} \"$FILE\" >/dev/null 2>&1 || printf '\n%s\n' {q(snippet)} >> \"$FILE\"",
    ])
    return docker_exec(container_name, command)


def _ensure_tally2_rule(container_name: str, pam_file: str, deny: int, unlock_time: int):
    snippet = f"auth required pam_tally2.so deny={deny} unlock_time={unlock_time}"
    command = "\n".join([
        "set -eu",
        f"FILE={q(pam_file)}",
        'if [ ! -f "$FILE" ]; then exit 3; fi',
        f"grep -F -- {q(snippet)} \"$FILE\" >/dev/null 2>&1 || printf '\n%s\n' {q(snippet)} >> \"$FILE\"",
    ])
    return docker_exec(container_name, command)


if __name__ == "__main__":
    container_name, args = parse_common_args("deploy_account_lockout_policy")
    pam_files = [str(path).strip() for path in args.get("pam_files", []) if str(path).strip()] or list(DEFAULT_PAM_FILES)
    deny = int(args.get("deny", 5) or 5)
    unlock_time = int(args.get("unlock_time", 900) or 900)
    target_services = [str(service).strip() for service in args.get("target_services", []) if str(service).strip()]
    applied = []
    errors = []

    module_available, module_name = _check_pam_module_available(container_name)
    if not module_available:
        raise SystemExit(
            emit_result("deploy_account_lockout_policy", container_name, "failed", {
                "error": "No supported PAM lockout module found (pam_faillock.so or pam_tally2.so). Install libpam-modules.",
                "pam_files": pam_files,
            })
        )

    for pam_file in pam_files:
        if module_name == "pam_faillock":
            result = _ensure_faillock_rule(container_name, pam_file, deny, unlock_time)
        else:
            result = _ensure_tally2_rule(container_name, pam_file, deny, unlock_time)
        if result.returncode == 0:
            applied.append({"pam_file": pam_file, "module": module_name, "deny": deny, "unlock_time": unlock_time})
        elif result.returncode == 3:
            pass
        else:
            errors.append({"action": f"pam_{module_name}", "pam_file": pam_file, **command_result_dict(result)})

    for service_name in target_services:
        verify = docker_exec(container_name, f"set +e\nps -ef | grep -F -- {q(service_name)} | grep -v grep >/dev/null 2>&1; echo $?")
        if (verify.stdout or "").strip().splitlines()[-1:] == ["0"]:
            applied.append({"service_verified": service_name})
        else:
            errors.append({"action": "verify_service", "service_name": service_name, **command_result_dict(verify)})

    status = "success" if applied and not errors else "failed"
    raise SystemExit(
        emit_result("deploy_account_lockout_policy", container_name, status, {
            "pam_files": pam_files,
            "target_services": target_services,
            "deny": deny,
            "unlock_time": unlock_time,
            "applied": applied,
            "errors": errors,
        })
    )
