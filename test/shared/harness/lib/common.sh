#!/usr/bin/env bash

sa_init_repo_paths() {
  TEST_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
  REPO_ROOT="$(cd "$TEST_ROOT/.." && pwd)"
  ROOT="$TEST_ROOT"
  RESULTS="$TEST_ROOT/.results"
  BIN="$REPO_ROOT/bin"
  mkdir -p "$RESULTS" "$BIN"
}

sa_make_tmp() {
  local prefix="${1:?prefix required}"
  mktemp -d "${TMPDIR:-/tmp}/${prefix}.XXXXXX"
}

sa_pick_ports() {
  local start="${1:-24000}"
  local span="${2:-20000}"
  PORT_BASE="${PORT_BASE:-$((start + RANDOM % span))}"
  MANAGER_PORT="${MANAGER_PORT:-$PORT_BASE}"
  GRPC_PORT="${GRPC_PORT:-$((PORT_BASE + 1))}"
  GATEWAY_HEALTH_PORT="${GATEWAY_HEALTH_PORT:-$((PORT_BASE + 2))}"
  MGR_URL="${MGR_URL:-http://127.0.0.1:$MANAGER_PORT}"
  GATEWAY_URL="${GATEWAY_URL:-http://127.0.0.1:$GATEWAY_HEALTH_PORT}"
}

sa_kill_pid_ref() {
  local ref="${1:?pid variable required}"
  local pid="${!ref:-}"
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
  fi
}

sa_cleanup_tmp() {
  local path="${1:-}"
  if [[ -n "$path" ]]; then
    rm -rf "$path"
  fi
}

sa_print_wait_debug() {
  local out="${1:?output path required}"
  shift || true
  echo "--- last response ---" >&2
  cat "$out" >&2 2>/dev/null || true
  for log_path in "$@"; do
    if [[ -n "$log_path" ]]; then
      echo "--- $log_path ---" >&2
      cat "$log_path" >&2 2>/dev/null || true
    fi
  done
}

sa_wait_contains() {
  local name="${1:?name required}"
  local needle="${2:?needle required}"
  local out="${3:?output path required}"
  shift 3
  local timeout="${SA_WAIT_TIMEOUT:-10}"
  local interval="${SA_WAIT_INTERVAL:-0.1}"
  local deadline=$((SECONDS + timeout))
  until "$@" >"$out" 2>"$out.err" && grep -Fq "$needle" "$out"; do
    if (( SECONDS >= deadline )); then
      echo "[${SA_TEST_NAME:-harness}][ERROR] timeout waiting for $needle via $name" >&2
      sa_print_wait_debug "$out" "${SA_WAIT_LOGS[@]:-}"
      echo "--- last error ---" >&2
      cat "$out.err" >&2 2>/dev/null || true
      return 1
    fi
    sleep "$interval"
  done
}

sa_wait_url_contains() {
  local url="${1:?url required}"
  local needle="${2:?needle required}"
  local out="${3:?output path required}"
  sa_wait_contains "$url" "$needle" "$out" curl -sf "$url"
}

sa_wait_glob() {
  local pattern="${1:?glob pattern required}"
  local name="${2:-$pattern}"
  local timeout="${SA_WAIT_TIMEOUT:-10}"
  local interval="${SA_WAIT_INTERVAL:-0.1}"
  local deadline=$((SECONDS + timeout))
  until compgen -G "$pattern" >/dev/null; do
    if (( SECONDS >= deadline )); then
      echo "[${SA_TEST_NAME:-harness}][ERROR] timeout waiting for $name" >&2
      for log_path in "${SA_WAIT_LOGS[@]:-}"; do
        echo "--- $log_path ---" >&2
        cat "$log_path" >&2 2>/dev/null || true
      done
      return 1
    fi
    sleep "$interval"
  done
}

sa_wait_no_glob() {
  local pattern="${1:?glob pattern required}"
  local name="${2:-$pattern}"
  local timeout="${SA_WAIT_TIMEOUT:-10}"
  local interval="${SA_WAIT_INTERVAL:-0.1}"
  local deadline=$((SECONDS + timeout))
  while compgen -G "$pattern" >/dev/null; do
    if (( SECONDS >= deadline )); then
      echo "[${SA_TEST_NAME:-harness}][ERROR] timeout waiting for $name to disappear" >&2
      return 1
    fi
    sleep "$interval"
  done
}

sa_build_go_bins() {
  local app pkg
  for pkg in "$@"; do
    case "$pkg" in
      sysarmor-agent|sysarmor-content-sign) app="endpoint" ;;
      sysarmor-gateway|sysarmor-manager) app="manager" ;;
      sysarmorctl) app="cli" ;;
      *) echo "unsupported SysArmor binary: $pkg" >&2; return 2 ;;
    esac
    GOCACHE="${GOCACHE:-/tmp/sysarmor-go-cache}" CGO_ENABLED=0 go build -o "$BIN/$pkg" "$REPO_ROOT/apps/$app/cmd/$pkg"
  done
}

sa_start_postgres_gateway() {
  : "${SYSARMOR_POSTGRES_DSN:?SYSARMOR_POSTGRES_DSN is required}"
  : "${SYSARMOR_KAFKA_BROKERS:?SYSARMOR_KAFKA_BROKERS is required}"
  local extra_args=("$@")
  "$BIN/sysarmor-gateway" \
    --listen "127.0.0.1:$GRPC_PORT" \
    --health-listen "127.0.0.1:$GATEWAY_HEALTH_PORT" \
    --kafka-brokers "$SYSARMOR_KAFKA_BROKERS" \
    --postgres-driver "${SYSARMOR_POSTGRES_DRIVER:-postgres}" \
    --postgres-dsn "${SYSARMOR_POSTGRES_DSN:?SYSARMOR_POSTGRES_DSN is required}" \
    "${extra_args[@]}" \
    >"$TMP/gateway.log" 2>&1 &
  GATEWAY_PID=$!
}

sa_prepare_manager_pki() {
  local pki_dir="$TMP/manager-pki"
  bash "$REPO_ROOT/tools/pki/gen-agent-plane-mtls.sh" "$pki_dir" >/dev/null
  openssl genrsa -out "$pki_dir/artifact-signing-key.pem" 2048 >/dev/null 2>&1
  chmod 0600 "$pki_dir/artifact-signing-key.pem"
  openssl rsa -in "$pki_dir/artifact-signing-key.pem" -pubout \
    -out "$pki_dir/artifact-public.pem" >/dev/null 2>&1
  export SYSARMOR_AGENT_CA_CERT="$pki_dir/ca.pem"
  export SYSARMOR_AGENT_CA_KEY="$pki_dir/ca-key.pem"
  export SYSARMOR_ARTIFACT_PUBLIC_KEY="$pki_dir/artifact-public.pem"
  export SYSARMOR_ARTIFACT_DIR="$TMP/artifacts"
}

sa_start_postgres_manager() {
  : "${SYSARMOR_POSTGRES_DSN:?SYSARMOR_POSTGRES_DSN is required}"
  : "${SYSARMOR_KAFKA_BROKERS:?SYSARMOR_KAFKA_BROKERS is required}"
  local extra_args=("$@")
  : "${SYSARMOR_OPENSEARCH_URL:?SYSARMOR_OPENSEARCH_URL is required}"
  sa_prepare_manager_pki
  local jwt_dir="$TMP/manager-jwt"
  local jwt_issuer="sysarmor-test"
  local jwt_audience="sysarmor-manager"
  bash "$REPO_ROOT/tools/pki/gen-manager-jwt.sh" "$jwt_dir" >/dev/null
  SYSARMOR_MANAGER_JWT="$(bash "$REPO_ROOT/tools/auth/issue-manager-jwt.sh" "$jwt_dir/manager-jwt-private.pem" "$jwt_issuer" "$jwt_audience")"
  export SYSARMOR_MANAGER_JWT
  "$BIN/sysarmor-manager" \
    --listen "127.0.0.1:$MANAGER_PORT" \
    --kafka-brokers "$SYSARMOR_KAFKA_BROKERS" \
    --postgres-driver "${SYSARMOR_POSTGRES_DRIVER:-postgres}" \
    --postgres-dsn "${SYSARMOR_POSTGRES_DSN:?SYSARMOR_POSTGRES_DSN is required}" \
    --opensearch-url "$SYSARMOR_OPENSEARCH_URL" \
    --jwt-public-key "$jwt_dir/manager-jwt-public.pem" \
    --jwt-issuer "$jwt_issuer" \
    --jwt-audience "$jwt_audience" \
    "${extra_args[@]}" \
    >"$TMP/manager.log" 2>&1 &
  MGR_PID=$!
}

sa_manager_curl() {
  command curl -H "Authorization: Bearer ${SYSARMOR_MANAGER_JWT:?manager JWT not initialized}" "$@"
}

sa_manager_ctl() {
  "$BIN/sysarmorctl" --manager-url "$MGR_URL" --json manager "$@"
}
