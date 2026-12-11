import json

from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


CANDIDATE_LOCATIONS = [
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/systemd/system",
    "/var/spool/cron",
    "/etc/rc.local",
    "/etc/profile.d",
]


if __name__ == "__main__":
    container_name, args = parse_common_args("hunt_persistence_locations")
    candidate_locations = [str(path).strip() for path in args.get("candidate_locations", []) if str(path).strip()] or list(CANDIDATE_LOCATIONS)
    focus_terms = [str(term).strip() for term in args.get("focus_terms", []) if str(term).strip()]

    findings = []
    errors = []
    for location in candidate_locations:
        command = "\n".join([
            "set +e",
            f"if [ -d {q(location)} ]; then find {q(location)} -maxdepth 2 -type f -printf '%p\n'; exit 0; fi",
            f"if [ -f {q(location)} ]; then printf '%s\n' {q(location)}; exit 0; fi",
            "exit 3",
        ])
        result = docker_exec(container_name, command)
        if result.returncode not in (0, 3):
            errors.append({"location": location, **command_result_dict(result)})
            continue
        for raw_path in (result.stdout or "").splitlines():
            path = raw_path.strip()
            if not path:
                continue
            score = 0
            reasons = []
            for term in focus_terms:
                if term and term.lower() in path.lower():
                    score += 2
                    reasons.append(f"focus_term:{term}")
            if any(token in path.lower() for token in ("backupd", "shell", "payload", "autorun", "service")):
                score += 1
                reasons.append("name_indicator")
            findings.append({"path": path, "score": score, "reasons": reasons})

    findings.sort(key=lambda item: (-item["score"], item["path"]))
    status = "success" if not errors else "failed"
    raise SystemExit(
        emit_result("hunt_persistence_locations", container_name, status, {
            "candidate_locations": candidate_locations,
            "focus_terms": focus_terms,
            "findings": findings,
            "errors": errors,
        })
    )
