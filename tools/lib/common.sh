# SPDX-License-Identifier: MPL-2.0
# Shared helpers for the macOS build scripts. Source this file; do not run it.

set -euo pipefail

FUZE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FUZE_TOOLCHAIN="${FUZE_TOOLCHAIN:-$FUZE_ROOT/.toolchain}"
FUZE_PINS="$FUZE_ROOT/tools/dependency-pins.json"
FUZE_NATIVE_DIR="${FUZE_NATIVE_DIR:-$FUZE_ROOT/build/macos-native}"

fuze_log() { printf '==> %s\n' "$*" >&2; }
fuze_die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# Host tools run natively on Apple silicon even if the calling shell is
# translated. ARCHS denotes the outputs, not the SDK to install or run.
fuze_host_arch() {
  if [[ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" == 1 ]]; then
    echo arm64
  else
    case "$(uname -m)" in
      arm64) echo arm64 ;;
      x86_64) echo x86_64 ;;
      *) fuze_die "unsupported build host $(uname -m)" ;;
    esac
  fi
}

# bin/internal/shared.sh may run "dart pub upgrade" before it processes
# Flutter's own arguments. Mirror its cache key and timestamp check before
# *any* invocation, even "flutter config", when working offline.
fuze_require_offline_flutter() {
  local cache="$1/bin/cache" tools="$1/packages/flutter_tools" key
  key="$(fuze_pin flutter.commit):${FLUTTER_TOOL_ARGS:-}"
  [[ -f "$cache/flutter_tools.snapshot" && -s "$cache/flutter_tools.snapshot" && -s "$cache/flutter_tools.stamp" \
      && "$(< "$cache/flutter_tools.stamp")" == "$key" \
      && -s "$tools/pubspec.yaml" && -s "$tools/pubspec.lock" \
      && ! "$tools/pubspec.yaml" -nt "$tools/pubspec.lock" ]] \
    || fuze_die "offline build requires an initialized, current Flutter tool cache; run tools/bootstrap-macos.sh online"
  /usr/bin/python3 -I -B "$FUZE_ROOT/tools/lib/flutter_offline.py" "$1" "$FUZE_PINS" \
    || fuze_die "offline build requires a complete Flutter cache; run tools/bootstrap-macos.sh online"
}

# Hold an advisory lock on the open file description, inherited by Python
# from this shell. The lock is released even after an interrupted build.
# Keep the file outside the native outputs so --clean shares the same lock.
fuze_lock_native() {
  mkdir -p "$FUZE_ROOT/build"
  local lock="$FUZE_ROOT/build/.fuzeengine.lock"
  # The dispatcher holds this descriptor across both child scripts. Also
  # lock direct invocations of either script, using the same lock file.
  if [[ "${FUZE_NATIVE_LOCK:-}" != "$lock" ]]; then
    exec 9>>"$lock"
    export FUZE_NATIVE_LOCK="$lock"
  fi
  /usr/bin/python3 -I -c 'import fcntl, os, sys
if not os.path.samestat(os.fstat(9), os.stat(sys.argv[1])):
    sys.exit("invalid inherited native build lock")
fcntl.flock(9, fcntl.LOCK_EX)' "$lock"
}

fuze_xcode_native_dir() {
  local output="${FUZE_XCODE_NATIVE_DIR:-${CONFIGURATION_TEMP_DIR:-}/FuzeEngine}"
  [[ "${CONFIGURATION_TEMP_DIR:-}" == /* && "$output" == /* && "$output" != / ]] \
    || fuze_die "Xcode did not provide an absolute CONFIGURATION_TEMP_DIR and native output directory"
  [[ ! -L "$output" && ( "$output" == "$CONFIGURATION_TEMP_DIR/FuzeEngine" || \
      "$output" == "$FUZE_ROOT/build/.macos-native."?????? ) ]] \
    || fuze_die "unexpected Xcode native output directory: $output"
  printf '%s\n' "$output"
}

# Called under the native lock by each writer, including direct invocations.
# Xcode and mktemp may already have created empty output directories.
fuze_prepare_native_output() {
  /usr/bin/python3 -I - "$1" "$FUZE_ROOT" "${2:-write}" <<'PY'
import json
import os
from pathlib import Path
import sys

output, checkout = map(Path, sys.argv[1:3])
readonly = sys.argv[3] == "read"
marker = output / ".fuzevpn-native-output"
if not output.is_absolute() or ".." in output.parts or output == Path("/") or output.is_symlink():
    sys.exit(f"invalid native output directory: {output}")
if (checkout / "build").is_symlink():
    sys.exit("build must not be a symbolic link")

def fail(error):
    raise error

existed = output.exists()
if not readonly:
    output.mkdir(parents=True, exist_ok=True)
# A checkout's lock serializes its own notices as well as native outputs.
# A second checkout has another lock and must never own the same output.
identity = json.dumps([str(checkout.resolve()), str(output.resolve())]) + "\n"
owned = marker.is_file() and not marker.is_symlink() and marker.read_text() == identity
if not owned and (readonly or marker.exists() or (existed and output == checkout / "build/macos-native")):
    sys.exit(f"unowned native directory: {output}")
for root, folders, files in os.walk(output, onerror=fail):
    if not owned and files:
        sys.exit(f"unowned native directory: {output}")
    for name in folders + files:
        if (Path(root) / name).is_symlink():
            sys.exit(f"symbolic link in native output: {Path(root) / name}")
if not owned:
    try:
        with marker.open("x") as stream:
            stream.write(identity)
    except FileExistsError:
        sys.exit(f"another checkout claimed the native directory: {output}")
PY
}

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
  local requested
  read -r -a requested <<< "${ARCHS:-arm64 x86_64}"
  case "${requested[*]:-}" in
    arm64|x86_64|"arm64 x86_64"|"x86_64 arm64") printf '%s\n' "${requested[@]}" ;;
    *) fuze_die "invalid native architectures ${ARCHS:-}" ;;
  esac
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
