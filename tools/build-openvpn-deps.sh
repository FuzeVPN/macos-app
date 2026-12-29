#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Builds the native dependencies of OpenVPN 3 Core for the packet tunnel
# system extension, from source, with vcpkg at the pinned revision:
#
#   build/macos-native/lib/lib{ssl,crypto,lz4,fmt,xxhash}.a   universal (or Xcode's ARCHS)
#   build/macos-native/include/{openssl,asio,fmt,lz4*,xxh*}   headers; a header that
#                                       differs between the slices becomes a small
#                                       wrapper over build/macos-native/include-arch/<arch>
#   build/macos-native/notices/<port>-copyright.txt            licences
#   third_party/openvpn3-core/vcpkg_installed/<triplet>         install tree of each slice
#                                       (checked by test/dependency_lock_test.dart)
#
# Inputs, all from tools/dependency-pins.json:
#   * vcpkg at `vcpkg.commit`, cloned into .toolchain/vcpkg. An existing
#     checkout is verified and moved to the pinned commit only when it has no
#     local modification; it is never reset.
#   * the vcpkg tool, built from the vcpkg-tool sources named by
#     scripts/vcpkg-tool-metadata.txt of that commit and checked against
#     their SHA-512 (no prebuilt vcpkg binary). CMake for that build comes
#     from scripts/vcpkg-tools.json of the same commit, SHA-512 checked.
#     FUZE_VCPKG_TOOL=prebuilt uses bootstrap-vcpkg.sh instead (the release
#     binary, SHA-512 checked by the script); signed builds refuse it.
#   * the ports of `vcpkg.manifest` that OpenVPN 3 Core uses on macOS (asio,
#     fmt, lz4, openssl, xxhash) with its baseline and version overrides,
#     the overlays of `vcpkg.overlays` (OpenSSL 3.5.10 with
#     no-autoload-config, Asio 1.36.0) and the triplets of
#     `vcpkg.overlay_triplets` (static, release, macOS 13, hidden symbols).
#     Windows-only and test-only ports of the manifest are left out.
#
# Each slice is installed in its own vcpkg install root (manifest mode would
# remove the other slice from a shared one), in a minimal environment, so
# that the settings of an Xcode build phase never reach the port builds.
# Downloads and the binary cache stay under .toolchain. Re-running is cheap:
# a matching stamp skips everything.
#
# Options:
#   --force   rebuild even when the stamp matches the inputs
#
# Environment:
#   ARCHS               slices to build (Xcode); default arm64 x86_64
#   FUZE_VCPKG_TOOL     source (default) or prebuilt
#   FUZE_OFFLINE=1      never download (vcpkg must find everything cached)
#
# The linking target needs: -lssl -lcrypto -llz4 -lfmt (xxhash is built for
# its notice and headers; OpenVPN 3 Core uses it only in server code).

source "$(dirname "$0")/lib/common.sh"

force=0
xcode_dir=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --force) force=1 ;;
    --from-xcode) xcode_dir="$(fuze_xcode_native_dir)" ;;
    -h|--help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) fuze_die "unknown option $1" ;;
  esac
  shift
done

[[ "$(uname -s)" == "Darwin" ]] || fuze_die "the OpenVPN dependencies are built on macOS"
fuze_require git curl unzip tar shasum lipo cmp ditto xcrun /usr/bin/python3

# vcpkg needs pkg-config to build OpenSSL (vcpkg_configure_make) and to check
# the installed .pc files (vcpkg_fixup_pkgconfig); macOS does not ship one.
# Checked first, before the slow clone and tool build.
pkg_config=""
for candidate in "$(command -v pkg-config 2>/dev/null || true)" "$(command -v pkgconf 2>/dev/null || true)" \
                 /opt/homebrew/bin/pkg-config /usr/local/bin/pkg-config /opt/homebrew/bin/pkgconf /usr/local/bin/pkgconf; do
  if [[ -n "$candidate" && -x "$candidate" ]]; then pkg_config="$candidate"; break; fi
done
[[ -n "$pkg_config" ]] || fuze_die "pkg-config is required by vcpkg to build OpenSSL and Asio (brew install pkgconf)"

# Ports built for macOS, in the order of the notices.
ports=(openssl asio lz4 fmt xxhash)
# Static libraries exported (name without lib/.a); xxhash is optional.
libraries=(ssl crypto lz4 fmt xxhash)

vcpkg_repository="$(fuze_pin vcpkg.repository)"
vcpkg_commit="$(fuze_pin vcpkg.commit)"
vcpkg_tool="${FUZE_VCPKG_TOOL:-source}"
[[ "$vcpkg_tool" == source || "$vcpkg_tool" == prebuilt ]] \
  || fuze_die "FUZE_VCPKG_TOOL must be source or prebuilt"
manifest="$FUZE_ROOT/$(fuze_pin vcpkg.manifest)"
overlays="$FUZE_ROOT/$(fuze_pin vcpkg.overlays)"
overlay_triplets="$FUZE_ROOT/$(fuze_pin vcpkg.overlay_triplets)"
[[ "$vcpkg_commit" =~ ^[0-9a-f]{40}$ ]] || fuze_die "vcpkg.commit is not a full commit hash"
[[ "$vcpkg_repository" == https://* ]] || fuze_die "vcpkg.repository must be an https URL"
[[ -f "$manifest" ]] || fuze_die "missing $manifest"
[[ -d "$overlays" ]] || fuze_die "missing $overlays"

vcpkg_root="$FUZE_TOOLCHAIN/vcpkg"
work_root="$FUZE_TOOLCHAIN/vcpkg-work"
downloads="$FUZE_TOOLCHAIN/downloads/vcpkg"
binary_cache="$FUZE_TOOLCHAIN/vcpkg-binary-cache"
installed_mirror="$(dirname "$manifest")/vcpkg_installed"
stamp_file="$FUZE_NATIVE_DIR/lib/.openvpn-deps.stamp"
stamp_tool="$FUZE_ROOT/tools/lib/native_stamp.py"

triplet_of() {
  case "$1" in
    arm64) echo arm64-osx-fuzevpn ;;
    x86_64) echo x64-osx-fuzevpn ;;
    *) fuze_die "unsupported architecture $1" ;;
  esac
}

architectures=()
while read -r arch; do architectures+=("$arch"); done < <(fuze_architectures)
[[ ${#architectures[@]} -gt 0 ]] || fuze_die "no architecture to build"
for arch in "${architectures[@]}"; do
  triplet="$(triplet_of "$arch")"
  [[ -f "$overlay_triplets/$triplet.cmake" ]] || fuze_die "missing triplet $overlay_triplets/$triplet.cmake"
done

host_arch="$(fuze_host_arch)"
host_triplet="$(triplet_of "$host_arch")"

# ---------------------------------------------------------------------------
# Stamp: everything that determines the exported files.

# The pins of the vcpkg build, canonical JSON.
pinned_inputs() {
  /usr/bin/python3 -I - "$FUZE_PINS" <<'PY'
import json, sys
pins = json.load(open(sys.argv[1]))
print(json.dumps({key: pins.get(key) for key in ("vcpkg", "openvpn_dependencies")}, sort_keys=True))
PY
}

stamp_inputs="$(
  {
    printf 'vcpkg=%s sdk=%s\n' "$vcpkg_commit" "$(xcrun --sdk macosx --show-sdk-version)"
    xcrun --sdk macosx clang --version | sed -n 1p
    printf 'tool=%s\n' "$vcpkg_tool"
    pinned_inputs
    for file in "$FUZE_ROOT/tools/build-openvpn-deps.sh" "$FUZE_ROOT/tools/lib/common.sh" "$stamp_tool" "$manifest" \
                "$overlay_triplets"/*.cmake; do
      printf '%s %s\n' "$(fuze_sha256 "$file")" "${file#"$FUZE_ROOT"/}"
    done
    (cd "$overlays" && find . -type f -print | LC_ALL=C sort | while read -r file; do
      printf '%s %s\n' "$(fuze_sha256 "$file")" "$file"
    done)
  } | shasum -a 256 | awk '{print $1}'
)"

openvpn_stamp() {
  /usr/bin/python3 -I -B "$stamp_tool" "$FUZE_NATIVE_DIR" "$stamp_inputs" "${architectures[*]}" \
    --vcpkg-tool "$vcpkg_tool" --xcode "$xcode_dir" "$@"
}

# --clean, engine publication and every reader of exported OpenVPN files
# use the same lock. Also serialize shared vcpkg work across checkouts.
fuze_lock_native
fuze_prepare_native_output "$FUZE_NATIVE_DIR"
if [[ -n "$xcode_dir" ]]; then
  fuze_prepare_native_output "$xcode_dir"
fi
if [[ "$force" == "0" ]] && openvpn_stamp; then
  fuze_log "OpenVPN 3 Core dependencies are up to date"
  exit 0
fi

# One build at a time (Xcode may start the phase while a manual build runs).
mkdir -p "$FUZE_TOOLCHAIN"
exec 8>>"$FUZE_TOOLCHAIN/.openvpn-deps.flock"
/usr/bin/python3 -I -c 'import fcntl; fcntl.flock(8, fcntl.LOCK_EX)'

# ---------------------------------------------------------------------------
# Minimal environment of every vcpkg and CMake invocation.

base_env=(
  "HOME=${HOME:-$FUZE_TOOLCHAIN}"
  "PATH=/usr/bin:/bin:/usr/sbin:/sbin"
  "TMPDIR=${TMPDIR:-/tmp}"
  "LANG=C"
  "LC_ALL=C"
)
# Keep the Xcode selected by the caller (xcode-select otherwise).
[[ -n "${DEVELOPER_DIR:-}" ]] && base_env+=("DEVELOPER_DIR=$DEVELOPER_DIR")

# ---------------------------------------------------------------------------
# vcpkg checkout at the pinned commit.

git_clean() {
  [[ -z "$(git -C "$1" status --porcelain --untracked-files=no)" ]]
}

if [[ -d "$vcpkg_root/.git" ]]; then
  head="$(git -C "$vcpkg_root" rev-parse HEAD)"
  if [[ "$head" != "$vcpkg_commit" ]]; then
    git_clean "$vcpkg_root" \
      || fuze_die "$vcpkg_root has local modifications; move it away to clone the pinned vcpkg"
    if ! git -C "$vcpkg_root" cat-file -e "$vcpkg_commit^{commit}" 2>/dev/null; then
      [[ "${FUZE_OFFLINE:-0}" == "1" ]] && fuze_die "offline build: vcpkg commit $vcpkg_commit is missing"
      fuze_log "Fetching vcpkg $vcpkg_commit"
      git -C "$vcpkg_root" fetch --quiet origin
    fi
    git -C "$vcpkg_root" -c advice.detachedHead=false checkout --quiet --detach "$vcpkg_commit"
  fi
else
  [[ -e "$vcpkg_root" ]] && fuze_die "$vcpkg_root exists but is not a git checkout"
  [[ "${FUZE_OFFLINE:-0}" == "1" ]] && fuze_die "offline build: vcpkg is not cloned"
  fuze_log "Cloning vcpkg $vcpkg_commit"
  rm -rf "$vcpkg_root.partial"
  # A full clone: manifest versioning reads port versions from the history.
  git clone --quiet --no-checkout "$vcpkg_repository" "$vcpkg_root.partial"
  git -C "$vcpkg_root.partial" -c advice.detachedHead=false checkout --quiet --detach "$vcpkg_commit"
  mv "$vcpkg_root.partial" "$vcpkg_root"
fi
[[ "$(git -C "$vcpkg_root" rev-parse HEAD)" == "$vcpkg_commit" ]] || fuze_die "vcpkg is not at $vcpkg_commit"
git_clean "$vcpkg_root" || fuze_die "$vcpkg_root has local modifications"

# ---------------------------------------------------------------------------
# The vcpkg tool.

# fetch_sha512 <url> <sha512> <destination>: downloads once and verifies.
fetch_sha512() {
  local url="$1" expected="$2" destination="$3" actual
  [[ "$expected" =~ ^[0-9a-fA-F]{128}$ ]] || fuze_die "no SHA-512 for $url"
  expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"
  mkdir -p "$(dirname "$destination")"
  if [[ -f "$destination" ]] && [[ "$(shasum -a 512 "$destination" | awk '{print $1}')" == "$expected" ]]; then
    return 0
  fi
  [[ "${FUZE_OFFLINE:-0}" == "1" ]] && fuze_die "offline build: $destination is missing or altered"
  fuze_log "Downloading $(basename "$destination")"
  curl --fail --location --proto '=https' --tlsv1.2 --retry 3 --silent --show-error \
    --output "$destination.partial" "$url"
  actual="$(shasum -a 512 "$destination.partial" | awk '{print $1}')"
  if [[ "$actual" != "$expected" ]]; then
    rm -f "$destination.partial"
    fuze_die "checksum mismatch for $url"
  fi
  mv "$destination.partial" "$destination"
}

tool_metadata() {
  sed -n "s/^$1=//p" "$vcpkg_root/scripts/vcpkg-tool-metadata.txt" | tr -d '\r' | head -n 1
}

# The cmake entry of scripts/vcpkg-tools.json for this host: url, sha512,
# archive, executable and version, one per line; nothing without an entry.
cmake_entry() {
  /usr/bin/python3 -I - "$vcpkg_root/scripts/vcpkg-tools.json" "$host_arch" <<'PY'
import json, os, sys
path, host = sys.argv[1], sys.argv[2]
if not os.path.isfile(path):
    sys.exit(0)
data = json.load(open(path))
tools = data.get("tools", []) if isinstance(data, dict) else data
accepted = {"arm64": {"arm64", "aarch64"}, "x86_64": {"x64", "amd64", "x86_64"}}[host]
for tool in tools:
    if tool.get("name") != "cmake" or tool.get("os") != "osx":
        continue
    arch = tool.get("arch")
    if arch and arch not in accepted:
        continue
    url = tool.get("url", "")
    print(url)
    print(tool.get("sha512", ""))
    print(tool.get("archive") or url.rsplit("/", 1)[-1])
    print(tool.get("executable", ""))
    print(tool.get("version", "unknown"))
    break
PY
}

# CMake of scripts/vcpkg-tools.json (the version vcpkg itself would fetch).
acquire_cmake() {
  local description url sha archive executable version directory
  description="$(cmake_entry || true)"
  if [[ -z "$description" ]]; then
    command -v cmake >/dev/null 2>&1 || fuze_die "CMake is required to build the vcpkg tool"
    command -v cmake
    return 0
  fi
  url="$(sed -n 1p <<<"$description")"
  sha="$(sed -n 2p <<<"$description")"
  archive="$(sed -n 3p <<<"$description")"
  executable="$(sed -n 4p <<<"$description")"
  version="$(sed -n 5p <<<"$description")"
  [[ "$url" == https://* && -n "$executable" && "$archive" != */* ]] || fuze_die "unexpected cmake entry in vcpkg-tools.json"
  fetch_sha512 "$url" "$sha" "$FUZE_TOOLCHAIN/downloads/vcpkg-bootstrap/$archive"
  directory="$FUZE_TOOLCHAIN/vcpkg-bootstrap/cmake-$version"
  if [[ ! -e "$directory/.complete" ]]; then
    rm -rf "$directory"
    mkdir -p "$directory"
    case "$archive" in
      *.zip) unzip -q "$FUZE_TOOLCHAIN/downloads/vcpkg-bootstrap/$archive" -d "$directory" ;;
      *) tar -xf "$FUZE_TOOLCHAIN/downloads/vcpkg-bootstrap/$archive" -C "$directory" ;;
    esac
    touch "$directory/.complete"
  fi
  local path="$directory/$executable"
  [[ -d "$path" ]] && path="$path/cmake"
  [[ -x "$path" ]] || fuze_die "cmake not found in $archive"
  printf '%s\n' "$path"
}

build_vcpkg_tool() {
  local tag source_sha marker
  tag="$(tool_metadata VCPKG_TOOL_RELEASE_TAG)"
  [[ "$tag" =~ ^[0-9A-Za-z._-]+$ ]] || fuze_die "no VCPKG_TOOL_RELEASE_TAG in vcpkg-tool-metadata.txt"
  marker="$vcpkg_root/.fuzevpn-vcpkg-tool"
  if [[ -x "$vcpkg_root/vcpkg" && "$(cat "$marker" 2>/dev/null)" == "$vcpkg_tool $tag" ]]; then
    return 0
  fi
  rm -f "$marker"
  case "$vcpkg_tool" in
    prebuilt)
      [[ "${FUZE_OFFLINE:-0}" == "1" ]] && fuze_die "offline build: the vcpkg tool is missing"
      fuze_log "Bootstrapping the vcpkg tool $tag (release binary)"
      env -i "${base_env[@]}" /bin/sh "$vcpkg_root/bootstrap-vcpkg.sh" -disableMetrics
      ;;
    source)
      # The tool build fetches fmt and CMakeRC with CMake FetchContent.
      [[ "${FUZE_OFFLINE:-0}" == "1" ]] && fuze_die "offline build: the vcpkg tool is missing (building it from source downloads fmt and CMakeRC)"
      source_sha="$(tool_metadata VCPKG_TOOL_SOURCE_SHA)"
      local archive="$FUZE_TOOLCHAIN/downloads/vcpkg-bootstrap/vcpkg-tool-$tag.zip"
      local build_root="$FUZE_TOOLCHAIN/vcpkg-bootstrap/vcpkg-tool-$tag"
      local cmake
      fetch_sha512 "https://github.com/microsoft/vcpkg-tool/archive/$tag.zip" "$source_sha" "$archive"
      cmake="$(acquire_cmake)"
      fuze_log "Building the vcpkg tool $tag from source"
      rm -rf "$build_root"
      mkdir -p "$build_root"
      unzip -q "$archive" -d "$build_root/src"
      local source_dir="$build_root/src/vcpkg-tool-$tag"
      [[ -f "$source_dir/CMakeLists.txt" ]] || fuze_die "unexpected layout of vcpkg-tool-$tag.zip"
      env -i "${base_env[@]}" "$cmake" -S "$source_dir" -B "$build_root/build" -G "Unix Makefiles" \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DVCPKG_DEVELOPMENT_WARNINGS=OFF \
        -DVCPKG_WARNINGS_AS_ERRORS=OFF -DVCPKG_ALLOW_APPLE_CLANG=ON -DVCPKG_BASE_VERSION="$tag" \
        -DCMAKE_OSX_ARCHITECTURES="$host_arch" >/dev/null
      env -i "${base_env[@]}" "$cmake" --build "$build_root/build" --target vcpkg \
        --parallel "$(sysctl -n hw.ncpu)" >/dev/null
      [[ -x "$build_root/build/vcpkg" ]] || fuze_die "the vcpkg tool build produced no binary"
      rm -f "$vcpkg_root/vcpkg"
      cp "$build_root/build/vcpkg" "$vcpkg_root/vcpkg"
      rm -rf "$build_root"
      ;;
  esac
  [[ -x "$vcpkg_root/vcpkg" ]] || fuze_die "the vcpkg tool is missing"
  printf '%s %s\n' "$vcpkg_tool" "$tag" > "$marker"
}

build_vcpkg_tool

# ---------------------------------------------------------------------------
# macOS manifest: the ports OpenVPN 3 Core uses, with the pinned baseline,
# version overrides and overlays.

manifest_dir="$work_root/manifest"
rm -rf "$manifest_dir"
mkdir -p "$manifest_dir"
/usr/bin/python3 -I - "$manifest" "$overlays" "$vcpkg_commit" "$manifest_dir" "${ports[@]}" <<'PY'
import json, os, sys
source, overlays, commit, target = sys.argv[1:5]
ports = sys.argv[5:]
manifest = json.load(open(source))
if manifest.get("builtin-baseline") != commit:
    sys.exit("error: builtin-baseline of %s is not vcpkg.commit" % source)
names = set()
for item in manifest.get("dependencies", []):
    names.add(item if isinstance(item, str) else item.get("name"))
missing = [port for port in ports if port not in names]
if missing:
    sys.exit("error: %s does not list %s" % (source, ", ".join(missing)))
result = {
    "name": "fuzevpn-openvpn-macos",
    "version-string": str(manifest.get("version-string", "0")),
    "dependencies": ports,
    "builtin-baseline": commit,
    "overrides": [entry for entry in manifest.get("overrides", []) if entry.get("name") in ports],
}
with open(os.path.join(target, "vcpkg.json"), "w") as stream:
    json.dump(result, stream, indent=2)
    stream.write("\n")
with open(os.path.join(target, "vcpkg-configuration.json"), "w") as stream:
    json.dump({"overlay-ports": [os.path.abspath(overlays)]}, stream, indent=2)
    stream.write("\n")
PY


vcpkg_env=("${base_env[@]}"
  "VCPKG_ROOT=$vcpkg_root"
  "VCPKG_DOWNLOADS=$downloads"
  "VCPKG_DEFAULT_BINARY_CACHE=$binary_cache"
  "VCPKG_DISABLE_METRICS=1"
)
# vcpkg_fixup_pkgconfig validates the installed .pc files with pkg-config.
vcpkg_env+=("PKG_CONFIG=$pkg_config")

# The source archives stay in $downloads (only build trees and packages are
# cleaned), so that an offline rebuild after a binary-cache miss has them.
install_options=(--clean-buildtrees-after-build --clean-packages-after-build)
if [[ "${FUZE_OFFLINE:-0}" == "1" ]]; then
  install_options+=(--no-downloads)
  vcpkg_env+=("X_VCPKG_ASSET_SOURCES=clear;x-block-origin")
fi

# The end of every port build log written by the failed install: vcpkg only
# names them, and a CI runner discards them with the build tree.
show_build_logs() {
  local marker="$1" log
  while IFS= read -r log; do
    if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
      printf '::group::%s\n' "${log#"$work_root/"}" >&2
    else
      printf -- '--- %s\n' "$log" >&2
    fi
    tail -n 150 "$log" >&2
    [[ -n "${GITHUB_ACTIONS:-}" ]] && printf '::endgroup::\n' >&2
  done < <(find "$work_root/buildtrees" -type f -name '*.log' -newer "$marker" 2>/dev/null | LC_ALL=C sort)
  return 0
}

mkdir -p "$downloads" "$binary_cache"
for arch in "${architectures[@]}"; do
  triplet="$(triplet_of "$arch")"
  root="$work_root/installed-$triplet"
  fuze_log "Building OpenVPN 3 Core dependencies for $arch ($triplet)"
  mkdir -p "$work_root/buildtrees"
  started_marker="$work_root/.install-started"
  : > "$started_marker"
  if ! env -i "${vcpkg_env[@]}" "$vcpkg_root/vcpkg" install \
    --x-manifest-root="$manifest_dir" \
    --x-install-root="$root" \
    --x-buildtrees-root="$work_root/buildtrees" \
    --x-packages-root="$work_root/packages" \
    --overlay-triplets="$overlay_triplets" \
    --triplet="$triplet" \
    --host-triplet="$host_triplet" \
    "${install_options[@]}"; then
    show_build_logs "$started_marker"
    fuze_die "vcpkg could not build the OpenVPN 3 Core dependencies for $triplet"
  fi
  [[ -f "$root/$triplet/include/openssl/configuration.h" ]] || fuze_die "OpenSSL is missing for $triplet"
  grep -q '^# *define OPENSSL_NO_AUTOLOAD_CONFIG' "$root/$triplet/include/openssl/configuration.h" \
    || fuze_die "OpenSSL for $triplet was not configured with no-autoload-config"
  # The install tree of the slice, where the dependency checks read it.
  rm -rf "$installed_mirror/$triplet"
  mkdir -p "$installed_mirror"
  ditto "$root/$triplet" "$installed_mirror/$triplet"
done

# ---------------------------------------------------------------------------
# Export: universal libraries, headers, notices.

first_arch="${architectures[0]}"
first_tree="$work_root/installed-$(triplet_of "$first_arch")/$(triplet_of "$first_arch")"
mkdir -p "$FUZE_NATIVE_DIR/lib" "$FUZE_NATIVE_DIR/include" "$FUZE_NATIVE_DIR/notices"
rm -f "$stamp_file"

for name in "${libraries[@]}"; do
  slices=()
  for arch in "${architectures[@]}"; do
    triplet="$(triplet_of "$arch")"
    library="$work_root/installed-$triplet/$triplet/lib/lib$name.a"
    if [[ ! -s "$library" ]]; then
      if [[ "$name" == "xxhash" ]]; then
        rm -f "$FUZE_NATIVE_DIR/lib/libxxhash.a"
        continue 2
      fi
      fuze_die "lib$name.a is missing for $triplet"
    fi
    slices+=("$library")
  done
  output="$FUZE_NATIVE_DIR/lib/lib$name.a"
  rm -f "$output.partial"
  if [[ ${#slices[@]} -eq 1 ]]; then
    cp "${slices[0]}" "$output.partial"
  else
    lipo -create "${slices[@]}" -output "$output.partial"
  fi
  mv "$output.partial" "$output"
done

# Never merge into a previous generation: a header removed upstream must
# disappear locally too. The engine is the only other owner of include/.
headers="$(mktemp -d "$FUZE_NATIVE_DIR/.headers.XXXXXX")"
trap 'rm -rf "${headers:?}"' EXIT
ditto "$first_tree/include" "$headers/include"
if [[ -f "$FUZE_NATIVE_DIR/include/fuzeengine.h" ]]; then
  cp "$FUZE_NATIVE_DIR/include/fuzeengine.h" "$headers/include/fuzeengine.h"
fi

write_wrapper() {
  local relative="$1" depth up="" arch condition first=1
  depth="$(tr -cd '/' <<<"$relative" | wc -c | tr -d ' ')"
  for ((i = 0; i <= depth; i++)); do up="../$up"; done
  {
    printf '/* Generated by tools/build-openvpn-deps.sh: this header differs between\n'
    printf '   the architecture slices of the native dependencies. */\n'
    for arch in "${architectures[@]}"; do
      case "$arch" in
        arm64) condition='defined(__arm64__) || defined(__aarch64__)' ;;
        x86_64) condition='defined(__x86_64__)' ;;
      esac
      if [[ $first -eq 1 ]]; then printf '#if %s\n' "$condition"; first=0
      else printf '#elif %s\n' "$condition"; fi
      printf '#include "%sinclude-arch/%s/%s"\n' "$up" "$arch" "$relative"
    done
    printf '#else\n#error "unsupported architecture"\n#endif\n'
  } > "$headers/include/$relative"
}

if [[ ${#architectures[@]} -gt 1 ]]; then
  differing=()
  while IFS= read -r relative; do
    relative="${relative#./}"
    for arch in "${architectures[@]:1}"; do
      tree="$work_root/installed-$(triplet_of "$arch")/$(triplet_of "$arch")"
      if ! cmp -s "$first_tree/include/$relative" "$tree/include/$relative"; then
        differing+=("$relative")
        break
      fi
    done
  done < <(cd "$first_tree/include" && find . -type f -print | LC_ALL=C sort)
  for relative in "${differing[@]+"${differing[@]}"}"; do
    for arch in "${architectures[@]}"; do
      tree="$work_root/installed-$(triplet_of "$arch")/$(triplet_of "$arch")"
      [[ -f "$tree/include/$relative" ]] || fuze_die "$relative is missing for $arch"
      mkdir -p "$(dirname "$headers/include-arch/$arch/$relative")"
      cp "$tree/include/$relative" "$headers/include-arch/$arch/$relative"
    done
    write_wrapper "$relative"
  done
  [[ ${#differing[@]} -gt 0 ]] && fuze_log "Per-architecture headers: ${differing[*]}"
fi

# All readers are behind the same native lock. Rename on the same volume
# and keep the previous directories in the temporary tree until exit.
for folder in include include-arch; do
  if [[ -d "$FUZE_NATIVE_DIR/$folder" ]]; then
    mv "$FUZE_NATIVE_DIR/$folder" "$headers/old-$folder"
  fi
  if [[ -d "$headers/$folder" ]]; then
    mv "$headers/$folder" "$FUZE_NATIVE_DIR/$folder"
  fi
done

for port in "${ports[@]}"; do
  notice="$first_tree/share/$port/copyright"
  [[ -f "$notice" && -s "$notice" ]] || fuze_die "the $port licence is missing"
  cp "$notice" "$FUZE_NATIVE_DIR/notices/$port-copyright.txt"
done

openvpn_stamp --write
fuze_log "OpenVPN 3 Core dependencies ready in $FUZE_NATIVE_DIR (${architectures[*]})"
