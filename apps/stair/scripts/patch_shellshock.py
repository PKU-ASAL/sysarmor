from common import command_result_dict, docker_exec, emit_result, parse_common_args, q


SHELLSHOCK_BASH_TEST = "env x='() { :;}; echo VULNERABLE' bash -c 'echo safe' 2>&1"
# CGI-based detection: test via localhost CGI endpoints using a shellshock
# payload in the User-Agent header.  This catches vulnerabilities that the
# direct bash test misses (e.g. when bash itself is patched but Apache still
# passes HTTP headers as env vars to CGI scripts).
SHELLSHOCK_CGI_SEARCH = r"""
set +e
found_vuln=0
for cgi_dir in /usr/lib/cgi-bin /usr/lib/cgi /var/www/cgi-bin /srv/http/cgi-bin /var/www/html/cgi-bin; do
  if [ -d "$cgi_dir" ] && [ -n "$(ls -A "$cgi_dir" 2>/dev/null)" ]; then
    for script in "$cgi_dir"/*; do
      [ -f "$script" ] || continue
      [ -x "$script" ] || continue
      script_name=$(basename "$script")
      # Try multiple URL patterns
      for url_path in "/cgi-bin/$script_name" "/cgi/$script_name"; do
        result=$(curl -s -o /dev/null -w '%{http_code}' \
          -H 'User-Agent: () { :;}; echo VULNERABLE' \
          "http://127.0.0.1$url_path" 2>/dev/null)
        echo "CGI_SCAN:$cgi_dir/$script_name url=$url_path http_code=$result"
        if [ "$result" != "000" ]; then
          found_vuln=1
        fi
      done
    done
  fi
done
if [ $found_vuln -eq 1 ]; then
  echo "CGI_DETECTED: at least one CGI endpoint responded"
fi
"""


def _http_cgi_shellshock_test(container_name: str) -> tuple[bool, str]:
    """Test shellshock via HTTP CGI path. Returns (vulnerable, details)."""
    result = docker_exec(container_name, SHELLSHOCK_CGI_SEARCH)
    output = (result.stdout or "").strip()
    return "CGI_DETECTED" in output, output


if __name__ == "__main__":
    container_name, args = parse_common_args("patch_shellshock")
    disable_cgi = bool(args.get("disable_cgi", True))
    cgi_directories = [str(d).strip() for d in args.get("cgi_directories", []) if str(d).strip()]
    remove_cgi_scripts = [str(p).strip() for p in args.get("remove_cgi_scripts", []) if str(p).strip()]
    verify_only = bool(args.get("verify_only", False))

    applied = []
    errors = []

    # Detection: test both direct bash and HTTP CGI path
    bash_result = docker_exec(container_name, SHELLSHOCK_BASH_TEST)
    bash_vulnerable = "VULNERABLE" in (bash_result.stdout or "")
    cgi_vulnerable, cgi_details = _http_cgi_shellshock_test(container_name)
    vulnerable = bash_vulnerable or cgi_vulnerable

    if verify_only:
        raise SystemExit(
            emit_result("patch_shellshock", container_name, "success", {
                "vulnerable": vulnerable,
                "bash_vulnerable": bash_vulnerable,
                "cgi_vulnerable": cgi_vulnerable,
                "cgi_scan_details": cgi_details,
                "verify_only": True,
                "detection_output": (bash_result.stdout or "").strip(),
            })
        )

    if disable_cgi:
        # Check whether a2dismod is available and Apache/httpd is running
        check_apache_cmd = "set +e; which a2dismod >/dev/null 2>&1 && (pgrep -x apache2 >/dev/null 2>&1 || pgrep -x httpd >/dev/null 2>&1); echo $?"
        check_result = docker_exec(container_name, check_apache_cmd)
        apache_available = check_result.stdout.strip().splitlines()[-1:] == ["0"]

        if apache_available:
            disable_cmd = "\n".join([
                "set +e",
                "a2dismod cgi 2>/dev/null; a2dismod cgid 2>/dev/null",
                "apachectl graceful 2>/dev/null || apache2ctl graceful 2>/dev/null || true",
            ])
            result = docker_exec(container_name, disable_cmd)
            if result.returncode == 0:
                # Verify mod_cgi was actually unloaded
                verify_cmd = "apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null || true"
                verify_result = docker_exec(container_name, verify_cmd)
                if "cgi" not in (verify_result.stdout or "").lower():
                    applied.append("disable_mod_cgi")
                else:
                    errors.append({"action": "disable_cgi", "reason": "mod_cgi_still_loaded_after_disable",
                                   "output": (verify_result.stdout or "").strip()[:200]})
            else:
                errors.append({"action": "disable_cgi", **command_result_dict(result)})
        else:
            applied.append("disable_mod_cgi_skipped_no_apache")

    for cgi_dir in cgi_directories:
        chmod_result = docker_exec(container_name, f"set -eu\nif [ -d {q(cgi_dir)} ]; then chmod -R 000 {q(cgi_dir)}; fi")
        if chmod_result.returncode == 0:
            applied.append(f"lock_cgi_dir:{cgi_dir}")
        else:
            errors.append({"action": "lock_cgi_dir", "path": cgi_dir, **command_result_dict(chmod_result)})

    for script_path in remove_cgi_scripts:
        rm_result = docker_exec(container_name, f"set -eu\nif [ -e {q(script_path)} ]; then rm -f {q(script_path)}; fi")
        if rm_result.returncode == 0:
            applied.append(f"remove_script:{script_path}")
        else:
            errors.append({"action": "remove_script", "path": script_path, **command_result_dict(rm_result)})

    # Post-detection: test both methods again
    post_bash_result = docker_exec(container_name, SHELLSHOCK_BASH_TEST)
    post_bash_vulnerable = "VULNERABLE" in (post_bash_result.stdout or "")
    post_cgi_vulnerable, post_cgi_details = _http_cgi_shellshock_test(container_name)
    still_vulnerable = post_bash_vulnerable or post_cgi_vulnerable

    status = "failed" if errors else ("success" if applied else "failed")
    raise SystemExit(
        emit_result("patch_shellshock", container_name, status, {
            "initially_vulnerable": vulnerable,
            "initially_bash_vulnerable": bash_vulnerable,
            "initially_cgi_vulnerable": cgi_vulnerable,
            "still_vulnerable": still_vulnerable,
            "still_bash_vulnerable": post_bash_vulnerable,
            "still_cgi_vulnerable": post_cgi_vulnerable,
            "disable_cgi": disable_cgi,
            "cgi_directories": cgi_directories,
            "remove_cgi_scripts": remove_cgi_scripts,
            "applied": applied,
            "errors": errors,
        })
    )
