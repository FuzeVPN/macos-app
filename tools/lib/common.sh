# SPDX-License-Identifier: MPL-2.0
# Shared helpers for the macOS build scripts. Source this file; do not run it.

set -euo pipefail

FUZE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FUZE_TOOLCHAIN="${FUZE_TOOLCHAIN:-$FUZE_ROOT/.toolchain}"
FUZE_PINS="$FUZE_ROOT/tools/dependency-pins.json"
FUZE_NATIVE_DIR="${FUZE_NATIVE_DIR:-$FUZE_ROOT/build/macos-native}"

fuze_log() { printf '==> %s\n' "$*" >&2; }
fuze_die() { printf 'error: %s\n' "$*" >&2; exit 1; }

fuze_require() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || fuze_die "$tool is required"
  done
}

# fuze_pin <jq-path>: prints a value of tools/dependency-pins.json.
fuze_pin() {
  /usr/bin/python3 - "$FUZE_PINS" "$1" <<'PY'
import json, sys
value = json.load(open(sys.argv[1]))
for part in sys.argv[2].split('.'):
    value = value[int(part)] if isinstance(value, list) else value[part]
print(value if not isinstance(value, (dict, list)) else json.dumps(value))
PY
}

# fuze_sha256 <file>: prints the SHA-256 of a file.
fuze_sha256() { shasum -a 256 "$1" | awk '{print $1}'; }

# fuze_fetch <url> <sha256> <destination>: downloads once and verifies.
fuze_fetch() {
  local url="$1" expected="$2" destination="$3"
  mkdir -p "$(dirname "$destination")"
  if [[ -f "$destination" ]] && [[ "$(fuze_sha256 "$destination")" == "$expected" ]]; then
    return 0
  fi
  [[ "${FUZE_OFFLINE:-0}" == "1" ]] && fuze_die "offline build: $destination is missing or altered"
  fuze_log "Downloading $(basename "$destination")"
  curl --fail --location --proto '=https' --tlsv1.2 --retry 3 --silent --show-error \
    --output "$destination.partial" "$url"
  local actual
  actual="$(fuze_sha256 "$destination.partial")"
  if [[ "$actual" != "$expected" ]]; then
    rm -f "$destination.partial"
    fuze_die "checksum mismatch for $url (expected $expected, got $actual)"
  fi
  mv "$destination.partial" "$destination"
}

# Architectures to build: Xcode's ARCHS when called from a build phase,
# otherwise both Apple silicon and Intel.
fuze_architectures() {
  if [[ -n "${ARCHS:-}" ]]; then
    printf '%s\n' $ARCHS
  else
    printf '%s\n' arm64 x86_64
  fi
}

fuze_go_arch() {
  case "$1" in
    arm64) echo arm64 ;;
    x86_64) echo amd64 ;;
    *) fuze_die "unsupported architecture $1" ;;
  esac
}

fuze_deployment_target() {
  echo "${MACOSX_DEPLOYMENT_TARGET:-13.0}"
}
