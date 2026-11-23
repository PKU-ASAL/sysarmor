#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
go_bin="${GO:-go}"
export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"

"$go_bin" test -count=1 ./apps/endpoint/internal/application/control
