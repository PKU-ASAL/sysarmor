import json

from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


SUSPICIOUS_EXTENSIONS = {".php", ".phtml", ".phar", ".php5", ".jsp", ".asp", ".aspx", ".cgi", ".pl", ".sh"}


if __name__ == "__main__":
    container_name, args = parse_common_args("scan_web_root_iocs")
    scan_dirs = [str(path).strip() for path in args.get("scan_dirs", []) if str(path).strip()]
    max_depth = int(args.get("max_depth", 4) or 4)
    recent_minutes = int(args.get("recent_minutes", 1440) or 1440)
    if not scan_dirs:
        scan_dirs = ["/var/www/html/uploads", "/var/www/html"]

    suspicious = []
    scan_errors = []
    for scan_dir in scan_dirs:
        command = "\n".join([
            "set +e",
            f"if [ ! -d {q(scan_dir)} ]; then exit 3; fi",
            f"find {q(scan_dir)} -maxdepth {max_depth} -type f -mmin -{recent_minutes} -printf '%p\n'",
        ])
        result = docker_exec(container_name, command)
        if result.returncode not in (0, 3):
            scan_errors.append({"scan_dir": scan_dir, **command_result_dict(result)})
            continue
        if result.returncode == 3:
            continue
        for raw_path in (result.stdout or "").splitlines():
            path = raw_path.strip()
            if not path:
                continue
            lower = path.lower()
            score = 0
            reasons = []
            for ext in SUSPICIOUS_EXTENSIONS:
                if lower.endswith(ext):
                    score += 2
                    reasons.append(f"extension:{ext}")
                    break
            if any(segment in lower for segment in ("shell", "cmd", "backdoor", "webshell")):
                score += 2
                reasons.append("name_indicator")
            if "/upload" in lower or "/uploads/" in lower:
                score += 1
                reasons.append("upload_path")
            if score:
                suspicious.append({"path": path, "score": score, "reasons": reasons})

    suspicious.sort(key=lambda item: (-item["score"], item["path"]))
    observations = [
        {
            "source": "filesystem",
            "raw_indicator": item["path"],
            "normalized_indicator": item["path"],
            "reasons": item.get("reasons", []),
        }
        for item in suspicious
    ]
    attack_observations = [
        {
            "technique": "web_executable_artifact",
            "entrypoint": item["path"],
            "target": item["path"],
            "raw_indicator": item["path"],
            "normalized_indicator": item["path"],
            "source_artifact": "filesystem",
            "confidence": "high" if item.get("score", 0) >= 3 else "medium",
        }
        for item in suspicious
    ]
    control_candidates = []
    upload_dirs = sorted({item["path"].rsplit("/", 1)[0] for item in suspicious if "/upload" in item["path"].lower()})
    for upload_dir in upload_dirs:
        control_candidates.append(
            {
                "tool_capability": "deploy_web_access_control",
                "args": {"deny_php_dirs": [upload_dir]},
                "rationale": "Suspicious executable artifact was observed in a web upload path.",
                "validates_against": [upload_dir],
            }
        )
    status = "success" if not scan_errors else "failed"
    raise SystemExit(
        emit_result("scan_web_root_iocs", container_name, status, {
            "scan_dirs": scan_dirs,
            "max_depth": max_depth,
            "recent_minutes": recent_minutes,
            "suspicious_files": suspicious,
            "scan_errors": scan_errors,
            "observations": observations,
            "attack_observations": attack_observations,
            "control_candidates": control_candidates,
        })
    )
