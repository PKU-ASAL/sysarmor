from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


if __name__ == "__main__":
    container_name, args = parse_common_args("audit_sudoers")
    sudoers_path = str(args.get("sudoers_path", "/etc/sudoers")).strip() or "/etc/sudoers"
    sudoers_d_path = str(args.get("sudoers_d_path", "/etc/sudoers.d")).strip() or "/etc/sudoers.d"
    remove_dangerous_rules = bool(args.get("remove_dangerous_rules", False))
    target_users = [str(u).strip() for u in args.get("target_users", []) if str(u).strip()]
    deny_users = [str(u).strip() for u in args.get("deny_users", []) if str(u).strip()]

    applied = []
    errors = []
    findings = []

    audit_cmd = "\n".join([
        "set +e",
        f"sudo -V 2>/dev/null | head -1",
        f"echo '---SUDOERS---'",
        f"cat {q(sudoers_path)} 2>/dev/null",
        f"echo '---SUDOERS_D---'",
        f"if [ -d {q(sudoers_d_path)} ]; then cat {q(sudoers_d_path)}/* 2>/dev/null; fi",
    ])
    audit_result = docker_exec(container_name, audit_cmd)
    sudo_version = ""
    sudoers_content = ""
    if audit_result.returncode == 0:
        output = audit_result.stdout or ""
        lines = output.split("---SUDOERS---")
        if len(lines) >= 2:
            sudo_version = lines[0].strip()
            rest = lines[1]
            parts = rest.split("---SUDOERS_D---")
            sudoers_content = parts[0].strip()
            if len(parts) > 1:
                sudoers_content += "\n" + parts[1].strip()

    for line in sudoers_content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("Defaults"):
            continue
        dangerous = False
        reasons = []
        if "NOPASSWD" in stripped:
            reasons.append("NOPASSWD")
            dangerous = True
        if "*" in stripped and "ALL" not in stripped.split("=")[0] if "=" in stripped else False:
            reasons.append("wildcard_in_command")
            dangerous = True
        if "ALL=(ALL)" in stripped and "NOPASSWD" in stripped:
            reasons.append("full_nopasswd_root")
            dangerous = True
        if any(vuln in stripped for vuln in ["/usr/bin/sudoedit", "sudoedit"]):
            reasons.append("sudoedit_potential_cve2015_5602")
            dangerous = True
        if target_users:
            if any(user in stripped for user in target_users):
                findings.append({"line": stripped, "reasons": reasons or ["target_user_match"], "dangerous": dangerous})
        elif dangerous:
            findings.append({"line": stripped, "reasons": reasons, "dangerous": True})

    if remove_dangerous_rules and findings:
        for finding in findings:
            if not finding.get("dangerous"):
                continue
            line_to_remove = finding["line"]
            remove_cmd = "\n".join([
                "set -eu",
                f"sed -i '\\|{line_to_remove.replace('/', '\\\\/')}|d' {q(sudoers_path)} 2>/dev/null || true",
                f"if [ -d {q(sudoers_d_path)} ]; then",
                f"  for f in {q(sudoers_d_path)}/*; do",
                f"    [ -f \"$f\" ] && sed -i '\\|{line_to_remove.replace('/', '\\\\/')}|d' \"$f\" 2>/dev/null || true",
                f"  done",
                f"fi",
            ])
            result = docker_exec(container_name, remove_cmd)
            if result.returncode == 0:
                applied.append(f"removed_rule:{line_to_remove[:80]}")
            else:
                errors.append({"action": "remove_rule", "line": line_to_remove[:80], **command_result_dict(result)})

    for user in deny_users:
        deny_cmd = "\n".join([
            "set -eu",
            f"sed -i '/^\\s*{q(user)}\\s/d' {q(sudoers_path)} 2>/dev/null || true",
            f"if [ -d {q(sudoers_d_path)} ]; then",
            f"  for f in {q(sudoers_d_path)}/*; do",
            f"    [ -f \"$f\" ] && sed -i '/^\\s*{q(user)}\\s/d' \"$f\" 2>/dev/null || true",
            f"  done",
            f"fi",
            f"rm -f {q(sudoers_d_path)}/{q(user)} 2>/dev/null || true",
        ])
        result = docker_exec(container_name, deny_cmd)
        if result.returncode == 0:
            applied.append(f"deny_user:{user}")
        else:
            errors.append({"action": "deny_user", "user": user, **command_result_dict(result)})

    visudo_check = docker_exec(container_name, f"set +e\nvisudo -c -f {q(sudoers_path)} 2>&1; echo RC=$?")

    status = "success" if not errors else "failed"
    raise SystemExit(
        emit_result("audit_sudoers", container_name, status, {
            "sudo_version": sudo_version,
            "sudoers_path": sudoers_path,
            "findings": findings,
            "remove_dangerous_rules": remove_dangerous_rules,
            "deny_users": deny_users,
            "applied": applied,
            "errors": errors,
            "visudo_check": command_result_dict(visudo_check),
        })
    )
