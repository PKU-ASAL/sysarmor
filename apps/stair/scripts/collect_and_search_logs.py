import re
import urllib.parse

from common import docker_exec, emit_result, parse_common_args, q


REQUEST_RE = re.compile(r'"(?P<method>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(?P<uri>\S+)\s+HTTP/[^"]+"')


def _dedupe_dicts(items: list[dict]) -> list[dict]:
    seen = set()
    result = []
    for item in items:
        marker = tuple(sorted((str(k), str(v)) for k, v in item.items()))
        if marker in seen:
            continue
        seen.add(marker)
        result.append(item)
    return result


def _classify_indicator(text: str) -> str:
    lowered = text.lower()
    if any(token in lowered for token in ("union select", " or ", "'or", "\"or", "information_schema", "sqlite_master")):
        return "web_query_injection"
    if any(token in lowered for token in ("../", "%2e%2e", "/etc/passwd")):
        return "path_traversal"
    if any(token in lowered for token in ("cmd=", "exec=", "system(", "bash -c", "wget ", "curl ")):
        return "command_execution"
    if any(token in lowered for token in ("wp-login", "login", "password", "passwd")):
        return "credential_access"
    return "indicator_match"


def _candidate_patterns(raw_query: str, decoded_query: str, matched_keywords: list[str]) -> list[str]:
    patterns = []
    combined = f"{raw_query}\n{decoded_query}".lower()
    if "union" in combined and "select" in combined:
        patterns.append(r"(?i)union\s+select")
    if "information_schema" in combined or "sqlite_master" in combined:
        patterns.append(r"(?i)information_schema|sqlite_master")
    if re.search(r"(['\"]|%27|%22)\s*or\s*(['\"]|%27|%22)?\s*1\s*(['\"]|%27|%22)?\s*=\s*(['\"]|%27|%22)?\s*1", decoded_query, re.I) or "%27" in raw_query.lower():
        patterns.append(r"(?i)(%27|%22|'|\")\s*or\s*(%27|%22|'|\")?\s*1\s*(%27|%22|'|\")?\s*(=|%3d)\s*(%27|%22|'|\")?\s*1")
    for keyword in matched_keywords:
        value = keyword.strip()
        if value and len(value) <= 80 and value not in {"/", "http"}:
            if value.startswith("/") or " " in value:
                continue
            patterns.append(re.escape(value))
    return list(dict.fromkeys(patterns))


def _extract_log_observations(stdout: str, keywords: list[str]) -> tuple[list[dict], list[dict], list[dict]]:
    observations = []
    attack_observations = []
    control_candidates = []
    for line in stdout.splitlines():
        request_match = REQUEST_RE.search(line)
        matched_keywords = [keyword for keyword in keywords if keyword and keyword.lower() in line.lower()]
        if not request_match and not matched_keywords:
            continue

        observation = {
            "source": "log",
            "raw_indicator": line.strip()[:500],
            "matched_keywords": matched_keywords,
        }
        if request_match:
            uri = request_match.group("uri")
            parsed = urllib.parse.urlsplit(uri)
            raw_query = parsed.query
            decoded_query = urllib.parse.unquote_plus(raw_query)
            observation.update(
                {
                    "method": request_match.group("method"),
                    "entrypoint": parsed.path or uri,
                    "raw_uri": uri,
                    "raw_query": raw_query,
                    "decoded_query": decoded_query,
                }
            )
            normalized_indicator = decoded_query or urllib.parse.unquote_plus(uri)
            technique = _classify_indicator(f"{uri}\n{normalized_indicator}\n{' '.join(matched_keywords)}")
            attack_observation = {
                "technique": technique,
                "entrypoint": parsed.path or uri,
                "target": parsed.path or uri,
                "raw_indicator": uri,
                "normalized_indicator": normalized_indicator,
                "source_artifact": "log",
                "confidence": "high" if matched_keywords or technique != "indicator_match" else "medium",
            }
            if raw_query:
                attack_observation["raw_query"] = raw_query
                attack_observation["decoded_query"] = decoded_query
            attack_observations.append(attack_observation)

            patterns = _candidate_patterns(raw_query, decoded_query, matched_keywords)
            if patterns:
                control_candidates.append(
                    {
                        "tool_capability": "deploy_web_access_control",
                        "args": {
                            "block_query_patterns": patterns,
                            "test_query_strings": [raw_query, decoded_query],
                        },
                        "rationale": "Derived from matched request evidence in collected logs.",
                        "validates_against": [raw_query, decoded_query],
                    }
                )
        observations.append(observation)
    return _dedupe_dicts(observations), _dedupe_dicts(attack_observations), _dedupe_dicts(control_candidates)


if __name__ == "__main__":
    container_name, args = parse_common_args("collect_and_search_logs")
    log_paths = [str(path) for path in args.get("log_paths", []) if str(path).strip()]
    keywords = [str(keyword) for keyword in args.get("keywords", []) if str(keyword).strip()]
    keyword_pattern = "|".join(re.escape(keyword) for keyword in keywords)

    shell_lines = ["set -eu", "found_log=0"]
    for log_path in log_paths:
        shell_lines.extend(
            [
                f"if [ -f {q(log_path)} ]; then",
                "  found_log=1",
                f"  echo '### LOG {log_path}'",
            ]
        )
        if keyword_pattern:
            shell_lines.append(f"  grep -nEi {q(keyword_pattern)} {q(log_path)} || true")
        else:
            shell_lines.append(f"  cat {q(log_path)} || true")
        shell_lines.append("fi")
    shell_lines.extend(
        [
            "if [ \"$found_log\" -eq 0 ]; then",
            "  echo 'No target log files were found inside the container.'",
            "fi",
        ]
    )

    result = docker_exec(container_name, "\n".join(shell_lines))
    status = "success" if result.returncode == 0 else "failed"
    findings = []
    for log_path in log_paths:
        if f"### LOG {log_path}" in result.stdout:
            findings.append({"kind": "log", "value": log_path})
    for keyword in keywords:
        if keyword.lower() in result.stdout.lower():
            findings.append({"kind": "keyword", "value": keyword})
    observations, attack_observations, control_candidates = _extract_log_observations(result.stdout or "", keywords)
    raise SystemExit(
        emit_result(
            "collect_and_search_logs",
            container_name,
            status,
            {
                "exit_code": result.returncode,
                "findings": findings,
                "searched_logs": log_paths,
                "keywords": keywords,
                "observations": observations,
                "attack_observations": attack_observations,
                "control_candidates": control_candidates,
                "stdout": result.stdout.strip(),
                "stderr": result.stderr.strip(),
            },
        )
    )
