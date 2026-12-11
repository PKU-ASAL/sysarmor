#!/usr/bin/env bash
set -euo pipefail

vm_env_file="${1:?VM env file required}"
umask 077
mkdir -p "$(dirname "$vm_env_file")"
if [[ ! -f "$vm_env_file" ]]; then
  postgres_password="$(openssl rand -hex 24)"
  s3_secret="$(openssl rand -hex 24)"
  printf 'SYSARMOR_POSTGRES_PASSWORD=%s\nSYSARMOR_S3_SECRET_KEY=%s\n' \
    "$postgres_password" "$s3_secret" > "$vm_env_file"
fi
chmod 0600 "$vm_env_file"
