import re
import urllib.parse

from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


PHP_UPLOAD_DENY_SNIPPET = '''<Directory {dir_path}>
  <FilesMatch "\\.php$">
    Require all denied
  </FilesMatch>
</Directory>
'''

HTACCESS_BLOCK_START = "# BEGIN LLM4PLAYBOOK_BLOCK_QUERY"
HTACCESS_BLOCK_END = "# END LLM4PLAYBOOK_BLOCK_QUERY"


def _write_conf(container_name: str, conf_name: str, content: str, enable_commands: list[str]) -> tuple[bool, str]:
    command = "\n".join([
        "set -eu",
        f"printf '%s\\n' {q(content)} > /etc/apache2/conf-available/{q(conf_name)}",
        *enable_commands,
    ])
    result = docker_exec(container_name, command)
    return result.returncode == 0, (result.stderr or result.stdout or "").strip()


def _apache_configtest(container_name: str):
    return docker_exec(container_name, "apachectl -t 2>&1 || apache2ctl -t 2>&1")


def _rollback_conf(container_name: str, conf_name: str):
    conf_base = conf_name[:-5] if conf_name.endswith(".conf") else conf_name
    return docker_exec(
        container_name,
        "\n".join([
            "set +e",
            f"a2disconf {q(conf_base)} >/dev/null 2>&1 || true",
            f"rm -f /etc/apache2/conf-available/{q(conf_name)}",
        ]),
    )


def _deny_conf_name_for_dir(dir_path: str) -> str:
    return dir_path.strip("/").replace("/", "_") + "_deny_php.conf"


def _sync_htaccess_block(container_name: str, block_conf: str | None):
    lines = [
        "set +e",
        "WEBROOT=/var/www/html",
        "if [ -d \"$WEBROOT\" ]; then",
        "  HT=\"$WEBROOT/.htaccess\"",
        "  touch \"$HT\"",
        f"  sed -i '/{HTACCESS_BLOCK_START}/,/{HTACCESS_BLOCK_END}/d' \"$HT\" 2>/dev/null || true",
    ]
    if block_conf:
        managed_block = "\n".join([HTACCESS_BLOCK_START, block_conf.rstrip("\n"), HTACCESS_BLOCK_END, ""])
        lines.append(f"  printf '%s\\n' {q(managed_block)} >> \"$HT\"")
    lines.append("fi")
    return docker_exec(container_name, "\n".join(lines))


def _collect_existing_deny_conf_names(container_name: str) -> list[str]:
    result = docker_exec(
        container_name,
        "set +e\nls -1 /etc/apache2/conf-available/*_deny_php.conf 2>/dev/null || true",
    )
    conf_names: list[str] = []
    for line in str(result.stdout or "").splitlines():
        value = line.strip().split("/")[-1]
        if value and value.endswith(".conf") and value not in conf_names:
            conf_names.append(value)
    return conf_names


def _pattern_matches(pattern: str, query: str) -> bool:
    try:
        return re.search(pattern, query, re.I) is not None
    except re.error:
        return False


def _validate_query_patterns(patterns: list[str], query_strings: list[str]) -> list[dict]:
    failures = []
    for query in query_strings:
        raw_query = str(query)
        decoded_query = urllib.parse.unquote_plus(raw_query)
        if not any(_pattern_matches(pattern, raw_query) or _pattern_matches(pattern, decoded_query) for pattern in patterns):
            failures.append(
                {
                    "query_string": raw_query,
                    "decoded_query": decoded_query,
                    "reason": "No block_query_patterns entry matched this query string.",
                }
            )
    return failures


def _validate_uri_patterns(patterns: list[str], uri_strings: list[str]) -> list[dict]:
    failures = []
    for uri in uri_strings:
        raw_uri = str(uri)
        decoded_uri = urllib.parse.unquote_plus(raw_uri)
        if not any(_pattern_matches(pattern, raw_uri) or _pattern_matches(pattern, decoded_uri) for pattern in patterns):
            failures.append(
                {
                    "uri_string": raw_uri,
                    "decoded_uri": decoded_uri,
                    "reason": "No block_uri_patterns entry matched this URI string.",
                }
            )
    return failures


_GENERIC_INDICATOR_TOKENS = {
    "sql",
    "sqli",
    "webshell",
    "shell.php",
    "nmap",
    "/",
}


def _is_query_like_indicator(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    lower = text.lower()
    if lower in _GENERIC_INDICATOR_TOKENS:
        return False
    if lower.startswith("http://") or lower.startswith("https://"):
        return "?" in lower or "=" in lower
    if "?" in text or "=" in text:
        return True
    if "%3d" in lower or "%27" in lower:
        return True
    sql_markers = ("union", "select", "information_schema", "sleep(", "benchmark(", "or 1=1", "' or '1'='1")
    return any(marker in lower for marker in sql_markers)


def _normalize_test_query_inputs(inputs: list[str]) -> tuple[list[str], list[str]]:
    normalized: list[str] = []
    dropped: list[str] = []
    for raw in inputs:
        value = str(raw or "").strip()
        if not value:
            continue
        if _is_query_like_indicator(value):
            normalized.append(value)
        else:
            dropped.append(value)
    return list(dict.fromkeys(normalized)), list(dict.fromkeys(dropped))


def _is_uri_like_indicator(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    lower = text.lower()
    if lower.startswith("http://") or lower.startswith("https://"):
        return True
    if text.startswith("/"):
        return True
    if "/" in text and "." in text:
        # e.g. uploads/shell.php
        return True
    return False


def _normalize_test_uri_inputs(inputs: list[str]) -> tuple[list[str], list[str]]:
    normalized: list[str] = []
    dropped: list[str] = []
    for raw in inputs:
        value = str(raw or "").strip()
        if not value:
            continue
        if _is_uri_like_indicator(value):
            # Strip scheme+host so the pattern is compared against the URI path Apache sees.
            if value.lower().startswith("http://") or value.lower().startswith("https://"):
                parsed = urllib.parse.urlsplit(value)
                path = parsed.path or "/"
                normalized.append(path)
            else:
                normalized.append(value)
        else:
            dropped.append(value)
    return list(dict.fromkeys(normalized)), list(dict.fromkeys(dropped))


def _apache_transport_aware_pattern(pattern: str) -> str:
    return pattern.replace(r"\s+", r"(?:\s|\+|%20)+").replace(r"\s*", r"(?:\s|\+|%20)*").replace(r"\s", r"(?:\s|\+|%20)")


def _extract_replay_urls(values: list[str]) -> list[str]:
    urls: list[str] = []
    for raw in values:
        value = str(raw or "").strip()
        if not value:
            continue
        lower = value.lower()
        if lower.startswith("http://") or lower.startswith("https://"):
            urls.append(value)
    return list(dict.fromkeys(urls))


def _probe_http_status(container_name: str, url: str) -> tuple[str, dict]:
    probe = docker_exec(
        container_name,
        "\n".join(
            [
                "set +e",
                f"status=$(curl -s -o /dev/null -w '%{{http_code}}' {q(url)})",
                "rc=$?",
                "if [ \"$rc\" -eq 0 ]; then",
                "  echo \"HTTP_STATUS:$status\"",
                "else",
                "  echo \"CURL_ERROR:$rc\"",
                "fi",
            ]
        ),
    )
    output = (probe.stdout or "").strip()
    marker = output.splitlines()[-1] if output else ""
    if marker.startswith("HTTP_STATUS:"):
        return marker.split(":", 1)[1].strip(), command_result_dict(probe)
    return "", command_result_dict(probe)


def _classify_failure(error: dict) -> tuple[str, list[str]]:
    action = str(error.get("action", "")).strip().lower()
    if action == "block_query_pattern_validation":
        return (
            "pattern_validation_failed",
            [
                "Use only replayable query/payload examples in test_query_strings.",
                "Keep validates_against as evidence indicators, not regex-match test inputs.",
                "Broaden block_query_patterns to match decoded and URL-encoded replay payload forms.",
                "If the patterns target a path or filename (e.g. shell.php, /uploads/), move them to block_uri_patterns and put URI-form examples in test_uri_strings — block_query_patterns only matches Apache QUERY_STRING (after '?').",
            ],
        )
    if action == "block_uri_pattern_validation":
        return (
            "pattern_validation_failed",
            [
                "Use URI-form examples (paths like '/uploads/shell.php') in test_uri_strings.",
                "block_uri_patterns matches Apache REQUEST_URI — patterns must align with URI path components, not query parameters.",
                "If the regex actually targets a query payload (key=value form), move it to block_query_patterns and use test_query_strings instead.",
            ],
        )
    if action == "configtest":
        return (
            "apache_configtest_failed",
            [
                "Rollback or disable the incompatible managed conf from this action.",
                "Avoid deny_php_dirs snippets that depend on unavailable Apache/PHP modules.",
                "Apply minimal compatible config first, then re-run configtest before reload.",
            ],
        )
    if action == "reload":
        output_blob = " ".join(
            str(error.get(key, "")).lower()
            for key in ("stderr", "stdout", "reason")
        )
        if "address already in use" in output_blob or "could not bind" in output_blob:
            return (
                "http_port_conflict",
                [
                    "Run detect_service_bindings on port 80 to identify the conflicting listener.",
                    "Run reconcile_http_listener(port=80, desired_service=apache2, kill_conflict=true) before retrying deployment.",
                    "Do not repeat deploy_web_access_control until Apache owns the HTTP listener.",
                ],
            )
        return (
            "apache_reload_failed",
            [
                "Run detect_service_bindings or restart_service for apache2 to restore a healthy listener.",
                "If reload still fails, rollback the newly introduced managed conf and retry.",
                "After service recovery, redeploy only the minimal validated control set.",
            ],
        )
    if action == "live_replay_verification":
        return (
            "live_replay_not_blocked",
            [
                "Replay the exact attack URL and require blocked status before treating control as effective.",
                "Tighten block_query_patterns around the concrete query key/value sequence, not generic SQL tokens.",
                "If endpoint still returns 200, switch to a materially different rule shape before retrying.",
            ],
        )
    if action.startswith("disable_conf"):
        return (
            "rollback_failed",
            [
                "Inspect managed conf state and explicitly clear conflicting conf names.",
                "Use restart_service after cleanup to restore service continuity checks.",
            ],
        )
    return (
        "control_application_failed",
        [
            "Use the failure details to change control parameters materially on next attempt.",
        ],
    )


def _annotate_failures(errors: list[dict]) -> list[dict]:
    enriched: list[dict] = []
    for error in errors:
        if not isinstance(error, dict):
            continue
        failure_class, suggested = _classify_failure(error)
        payload = dict(error)
        payload["failure_class"] = failure_class
        payload["suggested_next_actions"] = suggested
        enriched.append(payload)
    return enriched


if __name__ == "__main__":
    container_name, args = parse_common_args("deploy_web_access_control")
    deny_php_dirs = [str(d).strip() for d in args.get("deny_php_dirs", []) if str(d).strip()]
    request_timeout = str(args.get("request_timeout", "")).strip()
    block_query_patterns = [str(p).strip() for p in args.get("block_query_patterns", []) if str(p).strip()]
    block_uri_patterns = [str(p).strip() for p in args.get("block_uri_patterns", []) if str(p).strip()]
    request_read_timeout = str(args.get("request_read_timeout", "")).strip()
    keepalive_timeout = str(args.get("keepalive_timeout", "")).strip()
    rollback = bool(args.get("rollback", False))
    disable_conf_names = [str(n).strip() for n in args.get("disable_conf_names", []) if str(n).strip()]
    disable_php_dirs = [str(d).strip() for d in args.get("disable_php_dirs", []) if str(d).strip()]
    clear_block_query_patterns = bool(args.get("clear_block_query_patterns", False))
    clear_block_uri_patterns = bool(args.get("clear_block_uri_patterns", False))
    clear_request_timeouts = bool(args.get("clear_request_timeouts", False))
    clear_htaccess_block = bool(args.get("clear_htaccess_block", False))
    test_query_strings = [str(qs).strip() for qs in args.get("test_query_strings", []) if str(qs).strip()]
    test_uri_strings = [str(qs).strip() for qs in args.get("test_uri_strings", []) if str(qs).strip()]
    validates_against = [str(qs).strip() for qs in args.get("validates_against", []) if str(qs).strip()]
    replay_urls = _extract_replay_urls(
        [str(qs).strip() for qs in args.get("replay_urls", []) if str(qs).strip()] + test_query_strings + test_uri_strings + validates_against
    )

    errors = []
    warnings = []
    applied = []
    applied_details = []
    created_conf_names = []
    disabled_conf_names = []
    control_effectiveness_tests = []

    if rollback:
        # Rollback defaults to temporary/overbroad controls only. Durable query
        # blocks require explicit clear_block_query_patterns=true or disable_conf_names.
        clear_request_timeouts = True
        disable_php_dirs = []
        disable_conf_names.extend(_collect_existing_deny_conf_names(container_name))

    if clear_block_query_patterns:
        disable_conf_names.append("block_query_patterns.conf")
    if clear_block_uri_patterns:
        disable_conf_names.append("block_uri_patterns.conf")
    if clear_request_timeouts:
        disable_conf_names.extend(["request_timeout.conf", "request_read_timeout.conf"])
    disable_conf_names.extend(_deny_conf_name_for_dir(path) for path in disable_php_dirs)

    disable_conf_names = list(dict.fromkeys(disable_conf_names))
    if block_query_patterns and (clear_block_query_patterns or "block_query_patterns.conf" in disable_conf_names):
        errors.append(
            {
                "action": "conflicting_block_query_control",
                "reason": "Do not clear or disable block_query_patterns.conf in the same call that deploys new block_query_patterns.",
            }
        )
        block_query_patterns = []
    if block_uri_patterns and (clear_block_uri_patterns or "block_uri_patterns.conf" in disable_conf_names):
        errors.append(
            {
                "action": "conflicting_block_uri_control",
                "reason": "Do not clear or disable block_uri_patterns.conf in the same call that deploys new block_uri_patterns.",
            }
        )
        block_uri_patterns = []

    for conf_name in disable_conf_names:
        result = _rollback_conf(container_name, conf_name)
        if result.returncode == 0:
            disabled_conf_names.append(conf_name)
            applied.append(f"disable_conf:{conf_name}")
            applied_details.append({"control": "disable_conf", "conf_name": conf_name})
        else:
            errors.append({"action": "disable_conf", "conf_name": conf_name, **command_result_dict(result)})

    if clear_htaccess_block or clear_block_query_patterns or clear_block_uri_patterns:
        htaccess_result = _sync_htaccess_block(container_name, None)
        if htaccess_result.returncode != 0:
            errors.append({"action": "clear_htaccess_block", **command_result_dict(htaccess_result)})
        else:
            applied.append("clear_htaccess_block")
            applied_details.append({"control": "clear_htaccess_block"})

    pattern_test_inputs, filtered_test_indicators = _normalize_test_query_inputs(test_query_strings)
    uri_test_inputs, filtered_uri_indicators = _normalize_test_uri_inputs(test_uri_strings)
    evidence_indicators = list(dict.fromkeys(validates_against))

    pattern_test_failures = _validate_query_patterns(block_query_patterns, pattern_test_inputs) if block_query_patterns and pattern_test_inputs else []
    if pattern_test_inputs or evidence_indicators:
        control_effectiveness_tests.append(
            {
                "control": "block_query_patterns",
                "test_inputs": pattern_test_inputs,
                "evidence_indicators": evidence_indicators,
                "filtered_inputs": filtered_test_indicators,
                "passed": not pattern_test_failures,
                "failures": pattern_test_failures,
            }
        )
    if pattern_test_failures:
        # Pattern validation failures are reported as warnings (not errors) so
        # the LLM can iterate, but the patterns are still deployed.  The
        # PhaseJudge decides whether hardening is sufficient.
        warnings.append(
            {
                "action": "block_query_pattern_validation",
                "failures": pattern_test_failures,
                "patterns": block_query_patterns,
            }
        )

    uri_test_failures = _validate_uri_patterns(block_uri_patterns, uri_test_inputs) if block_uri_patterns and uri_test_inputs else []
    if uri_test_inputs:
        control_effectiveness_tests.append(
            {
                "control": "block_uri_patterns",
                "test_inputs": uri_test_inputs,
                "filtered_inputs": filtered_uri_indicators,
                "passed": not uri_test_failures,
                "failures": uri_test_failures,
            }
        )
    if uri_test_failures:
        warnings.append(
            {
                "action": "block_uri_pattern_validation",
                "failures": uri_test_failures,
                "patterns": block_uri_patterns,
            }
        )


    for dir_path in deny_php_dirs:
        snippet = PHP_UPLOAD_DENY_SNIPPET.format(dir_path=dir_path)
        conf_name = _deny_conf_name_for_dir(dir_path)
        ok, output = _write_conf(
            container_name,
            conf_name,
            snippet,
            [f"a2enconf {q(conf_name)} 2>&1"],
        )
        if ok:
            created_conf_names.append(conf_name)
            applied.append(f"deny_php:{dir_path}")
            applied_details.append({"control": "deny_php", "path": dir_path, "conf_name": conf_name})
        else:
            errors.append({"action": "deny_php", "dir": dir_path, "stderr": output})

    if request_timeout or keepalive_timeout:
        lines = []
        if request_timeout:
            lines.append(f"Timeout {request_timeout}")
        if keepalive_timeout:
            lines.append(f"KeepAliveTimeout {keepalive_timeout}")
        ok, output = _write_conf(
            container_name,
            "request_timeout.conf",
            "\n".join(lines) + "\n",
            ["a2enconf request_timeout 2>&1"],
        )
        if ok:
            created_conf_names.append("request_timeout.conf")
            if request_timeout:
                applied.append(f"timeout:{request_timeout}")
            if keepalive_timeout:
                applied.append(f"keepalive_timeout:{keepalive_timeout}")
            applied_details.append(
                {
                    "control": "request_timeout",
                    "request_timeout": request_timeout,
                    "keepalive_timeout": keepalive_timeout,
                    "conf_name": "request_timeout.conf",
                }
            )
        else:
            errors.append({"action": "request_timeout", "stderr": output})

    if request_read_timeout:
        content = f"RequestReadTimeout {request_read_timeout}\n"
        ok, output = _write_conf(
            container_name,
            "request_read_timeout.conf",
            content,
            ["a2enmod reqtimeout 2>&1 || true", "a2enconf request_read_timeout 2>&1"],
        )
        if ok:
            created_conf_names.append("request_read_timeout.conf")
            applied.append(f"request_read_timeout:{request_read_timeout}")
            applied_details.append(
                {
                    "control": "request_read_timeout",
                    "value": request_read_timeout,
                    "conf_name": "request_read_timeout.conf",
                }
            )
        else:
            errors.append({"action": "request_read_timeout", "stderr": output})

    query_rewrite_body = ""
    uri_rewrite_body = ""

    if block_query_patterns:
        apache_block_query_patterns = [
            _apache_transport_aware_pattern(pat) for pat in block_query_patterns
        ]
        rules = ["RewriteEngine On"]
        for pat in apache_block_query_patterns:
            rules.append(f'RewriteCond %{{QUERY_STRING}} {pat} [NC]')
            rules.append('RewriteRule .* - [F,L]')
        query_rewrite_body = "\n".join(rules)
        block_conf = "\n".join([
            "<Directory /var/www/html>",
            "  AllowOverride FileInfo",
            f"  {query_rewrite_body.replace(chr(10), chr(10) + '  ')}",
            "</Directory>",
            "",
        ]) + "\n"
        ok, output = _write_conf(
            container_name,
            "block_query_patterns.conf",
            block_conf,
            ["a2enmod rewrite 2>&1 || true", "a2enconf block_query_patterns 2>&1"],
        )
        if ok:
            created_conf_names.append("block_query_patterns.conf")
            applied.append(f"block_query:{len(block_query_patterns)} patterns")
            applied_details.append(
                {
                    "control": "block_query_patterns",
                    "patterns": block_query_patterns,
                    "effective_patterns": apache_block_query_patterns,
                    "conf_name": "block_query_patterns.conf",
                }
            )
        else:
            errors.append({"action": "block_query", "stderr": output})

    if block_uri_patterns:
        apache_block_uri_patterns = [
            _apache_transport_aware_pattern(pat) for pat in block_uri_patterns
        ]
        rules = ["RewriteEngine On"]
        for pat in apache_block_uri_patterns:
            rules.append(f'RewriteCond %{{REQUEST_URI}} {pat} [NC]')
            rules.append('RewriteRule .* - [F,L]')
        uri_rewrite_body = "\n".join(rules)
        block_conf = "\n".join([
            "<Directory /var/www/html>",
            "  AllowOverride FileInfo",
            f"  {uri_rewrite_body.replace(chr(10), chr(10) + '  ')}",
            "</Directory>",
            "",
        ]) + "\n"
        ok, output = _write_conf(
            container_name,
            "block_uri_patterns.conf",
            block_conf,
            ["a2enmod rewrite 2>&1 || true", "a2enconf block_uri_patterns 2>&1"],
        )
        if ok:
            created_conf_names.append("block_uri_patterns.conf")
            applied.append(f"block_uri:{len(block_uri_patterns)} patterns")
            applied_details.append(
                {
                    "control": "block_uri_patterns",
                    "patterns": block_uri_patterns,
                    "effective_patterns": apache_block_uri_patterns,
                    "conf_name": "block_uri_patterns.conf",
                }
            )
        else:
            errors.append({"action": "block_uri", "stderr": output})

    if block_query_patterns or block_uri_patterns:
        combined_htaccess_lines = ["RewriteEngine On"]
        for body in (query_rewrite_body, uri_rewrite_body):
            if not body:
                continue
            for line in body.splitlines():
                stripped = line.strip()
                if stripped == "RewriteEngine On":
                    continue
                combined_htaccess_lines.append(line)
        combined_body = "\n".join(combined_htaccess_lines) + "\n"
        htaccess_result = _sync_htaccess_block(container_name, combined_body)
        if htaccess_result.returncode != 0:
            errors.append({"action": "htaccess_block_query", **command_result_dict(htaccess_result)})

    configtest = _apache_configtest(container_name)
    configtest_ok = configtest.returncode == 0
    rollback_results = []
    reload_result = None

    if not configtest_ok:
        for conf_name in reversed(created_conf_names):
            rollback_results.append({"conf_name": conf_name, **command_result_dict(_rollback_conf(container_name, conf_name))})
        errors.append({"action": "configtest", **command_result_dict(configtest)})
    else:
        reload_result = docker_exec(container_name, "apachectl graceful 2>&1 || apache2ctl graceful 2>&1")
        if reload_result.returncode != 0:
            for conf_name in reversed(created_conf_names):
                rollback_results.append({"conf_name": conf_name, **command_result_dict(_rollback_conf(container_name, conf_name))})
            errors.append({"action": "reload", **command_result_dict(reload_result)})
        elif (block_query_patterns or block_uri_patterns) and replay_urls:
            replay_results = []
            replay_failures = []
            for replay_url in replay_urls:
                observed_status, probe_detail = _probe_http_status(container_name, replay_url)
                passed = observed_status == "403"
                replay_results.append(
                    {
                        "url": replay_url,
                        "observed_status": observed_status,
                        "expected_status": 403,
                        "passed": passed,
                        "probe": probe_detail,
                    }
                )
                if not passed:
                    replay_failures.append(
                        {
                            "url": replay_url,
                            "observed_status": observed_status or "curl_failed",
                            "expected_status": 403,
                            "probe": probe_detail,
                        }
                    )
            control_effectiveness_tests.append(
                {
                    "control": "live_replay_http_status",
                    "replay_urls": replay_urls,
                    "expected_status": 403,
                    "passed": len(replay_failures) == 0,
                    "results": replay_results,
                }
            )
            if replay_failures:
                warnings.append(
                    {
                        "action": "live_replay_verification",
                        "expected_status": 403,
                        "failures": replay_failures,
                    }
                )

    applied_controls = []
    disabled_controls = []
    overbroad_controls = []
    validated_controls = []
    failed_controls = []
    for detail in applied_details:
        control = detail.get("control")
        if control:
            applied_controls.append(detail)
        if control == "deny_php" and str(detail.get("path", "")).rstrip("/") in {"/var/www/html", "/var/www"}:
            overbroad_controls.append({**detail, "reason": "Broad service webroot PHP denial can break application availability."})
        if control == "block_query_patterns":
            validated_controls.append({**detail, "validation": "apache_configtest_and_reload"})
        if control == "block_uri_patterns":
            validated_controls.append({**detail, "validation": "apache_configtest_and_reload"})
    for conf_name in disabled_conf_names:
        disabled_controls.append({"control": "disable_conf", "conf_name": conf_name})
    for error in _annotate_failures(errors):
        failed_controls.append(error)

    status = "success" if (applied or disabled_conf_names) and not errors else "failed"
    applied_paths = [f"/etc/apache2/conf-available/{item['conf_name']}" for item in applied_details if item.get("conf_name")]
    raise SystemExit(
        emit_result("deploy_web_access_control", container_name, status, {
            "applied": applied,
            "disabled_conf_names": disabled_conf_names,
            "applied_details": applied_details,
            "applied_paths": applied_paths,
            "applied_controls": applied_controls,
            "disabled_controls": disabled_controls,
            "validated_controls": validated_controls if status == "success" else [],
            "overbroad_controls": overbroad_controls,
            "failed_controls": failed_controls,
            "control_effectiveness_tests": control_effectiveness_tests,
            "evidence_indicators": evidence_indicators,
            "errors": errors,
            "warnings": warnings,
            "configtest": command_result_dict(configtest),
            "reload": command_result_dict(reload_result) if reload_result else None,
            "rollback_results": rollback_results,
        })
    )
