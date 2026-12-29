#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Builds the Go engine of the packet tunnel system extension
# (macos/engine: WireGuard, AmneziaWG, the Stealth relay and the tunnel
# checks) as a universal static library:
#
#   build/macos-native/lib/libfuzeengine.a       arm64 + x86_64 (or Xcode's ARCHS)
#   build/macos-native/include/fuzeengine.h      the C interface (copied as is)
#   build/notices/fuzeengine/                    Go, module and Xray notices, GNU GPL text
#
# The Xray-core module is never patched in place: its pinned archive is
# unpacked into a disposable stage, macos/engine/xray-macos.patch is applied,
# every patched file is checked against tools/dependency-pins.json, and the
# engine is built against that copy with the fuzevpn_xray_patched tag and the
# version stamp (main.stealthBuild). Without both, the engine refuses to start
# a Stealth relay.
#
# Go modules come from .toolchain/go-modules and are verified against
# macos/engine/go.sum. Missing modules are downloaded from proxy.golang.org
# unless FUZE_OFFLINE=1 (or --offline).
#
# Options:
#   --initialize   download and verify the locked module graph, then stop
#   --offline      never download (same as FUZE_OFFLINE=1)
#   --test         run go vet and the engine tests (-race, patched Xray, host
#                  architecture) before building
#   --test-only    run the tests and stop
#   --with-patched-sources COMMAND [ARGS...]
#                  run a Go tool in the checkout with the verified Xray
#                  replacement and build tag, leaving go.mod untouched
#   --force        rebuild even when the stamp matches the inputs
#
# The linking target needs: -lfuzeengine -framework CoreFoundation
# -framework Security -lresolv.

source "$(dirname "$0")/lib/common.sh"

initialize=0
run_tests=0
build=1
force=0
from_xcode=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --initialize) initialize=1 ;;
    --offline) export FUZE_OFFLINE=1 ;;
    --test) run_tests=1 ;;
    --test-only) run_tests=1; build=0 ;;
    --with-patched-sources)
      shift
      [[ $# -gt 0 ]] || fuze_die "missing command for --with-patched-sources"
      [[ "$initialize$run_tests$force$from_xcode" == 0000 ]] || fuze_die "choose only one engine operation"
      build=0
      break ;;
    --force) force=1 ;;
    --from-xcode) from_xcode=1 ;;
    *) fuze_die "unknown option $1" ;;
  esac
  shift
done

[[ "$(uname -s)" == "Darwin" ]] || fuze_die "the engine is built on macOS"
fuze_require xcrun lipo shasum unzip git /usr/bin/python3

engine_dir="$FUZE_ROOT/$(fuze_pin go_modules.directory)"
go_version="$(fuze_pin go.version)"
goroot="$FUZE_TOOLCHAIN/go$go_version"
go="$goroot/bin/go"
xray_module="$(fuze_pin xray.module)"
xray_version="$(fuze_pin xray.version)"
stealth_build="$(fuze_pin xray.stealth_build)"
patch="$FUZE_ROOT/$(fuze_pin xray.patch)"
notices_dir="$FUZE_ROOT/build/notices/fuzeengine"
library="$FUZE_NATIVE_DIR/lib/libfuzeengine.a"
header="$FUZE_NATIVE_DIR/include/fuzeengine.h"

host_arch="$(fuze_host_arch)"
go_host="$(fuze_go_arch "$host_arch")"

# The pinned Go SDK installed by tools/bootstrap-macos.sh, nothing else.
[[ -x "$go" ]] || fuze_die "Go $go_version is missing: run tools/bootstrap-macos.sh"
[[ "$(cat "$goroot/.fuze-archive-sha256" 2>/dev/null)" == "$(fuze_pin "go.darwin.$go_host.hash")" ]] \
  || fuze_die "$goroot was not installed from the pinned archive: run tools/bootstrap-macos.sh"

# Do not inherit machine-specific Go settings. "go mod download" ignores
# -mod=readonly and can consult the checksum service even with GOPROXY=off.
# Validate both sums of each requirement before any download command.
unset GOFLAGS GOEXPERIMENT GOPRIVATE GONOPROXY GONOSUMDB GOINSECURE GOBIN GODEBUG \
  GOOS GOARCH GOARM64 GOAMD64 CGO_ENABLED CGO_CFLAGS CGO_CPPFLAGS CGO_CXXFLAGS CGO_LDFLAGS CC CXX
export GOROOT="$goroot" GOENV=off GOWORK=off GOTOOLCHAIN=local
export GOPATH="$FUZE_TOOLCHAIN/go" GOMODCACHE="$FUZE_TOOLCHAIN/go-modules"
export GOCACHE="$FUZE_TOOLCHAIN/go-build-cache"
export GOFLAGS=-mod=readonly GOSUMDB=sum.golang.org GONOPROXY=none GONOSUMDB=none
export GOAMD64=v1 GOARM64=v8.0
if [[ "${FUZE_OFFLINE:-0}" == "1" ]]; then
  export GOPROXY=off GOSUMDB=off
else
  export GOPROXY=https://proxy.golang.org
fi

reported="$("$go" version)"
[[ "$reported" == "go version go$go_version darwin/$go_host" ]] \
  || fuze_die "unexpected Go toolchain: $reported"

cd "$engine_dir"

sdk="$(xcrun --sdk macosx --show-sdk-path)"
sdk_version="$(xcrun --sdk macosx --show-sdk-version)"
cc="$(xcrun --sdk macosx --find clang)"
deployment_target="$(fuze_deployment_target)"
architectures=()
while read -r arch; do architectures+=("$arch"); done < <(fuze_architectures)
[[ ${#architectures[@]} -gt 0 ]] || fuze_die "no architecture to build"

# Xcode links after this phase returns. Keep its input in its own build
# configuration, where a simultaneous command-line build cannot replace it.
# A single-slice Debug build must not overwrite the universal release notices.
xcode_dir=""
if [[ "$from_xcode" == 1 ]]; then
  xcode_dir="$(fuze_xcode_native_dir)"
  mkdir -p "$xcode_dir"
  if [[ ${#architectures[@]} == 1 ]]; then
    FUZE_NATIVE_DIR="$xcode_dir"
    library="$xcode_dir/lib/libfuzeengine.a"
    header="$xcode_dir/include/fuzeengine.h"
    notices_dir="$xcode_dir/notices/fuzeengine"
    xcode_dir=""
  fi
fi

stamp_tool="$FUZE_ROOT/tools/lib/native_stamp.py"
engine_stamp() {
  /usr/bin/python3 -I -B "$stamp_tool" "$FUZE_NATIVE_DIR" "$inputs" "${architectures[*]}" \
    --engine-notices "$notices_dir" --xcode "$xcode_dir" "$@"
}

# Keep the check, replacement of all outputs and publication of the stamp
# in one critical section. A locked reader sees one complete generation.
if [[ "$build" == 1 && "$initialize" == 0 ]]; then
  fuze_lock_native
  fuze_prepare_native_output "$FUZE_NATIVE_DIR"
  if [[ -n "$xcode_dir" ]]; then
    fuze_prepare_native_output "$xcode_dir"
  fi
  [[ ! -L "$FUZE_ROOT/build/notices" && ! -L "$notices_dir" ]] || fuze_die "symbolic link in native notices"
fi
pins_tool="$FUZE_ROOT/tools/lib/engine_pins.py"
requirements="$(/usr/bin/python3 -I "$pins_tool" "$FUZE_PINS" "$go")" \
  || fuze_die "engine dependency pins could not be verified"

# Everything that determines the library (tests do not). A matching stamp
# skips the build.
inputs="$(
  {
    printf 'go=%s sdk=%s target=%s archs=%s stealth=%s xray=%s\n' "$reported" "$sdk_version" \
      "$deployment_target" "${architectures[*]}" "$stealth_build" "$xray_version"
    "$cc" --version | sed -n 1p
    # The notices depend on the tool, its review, and the two guides it checks.
    for file in "$FUZE_ROOT/tools/build-engine.sh" "$FUZE_ROOT/tools/lib/common.sh" "$FUZE_ROOT/licenses/GPL-3.0.txt" \
                "$FUZE_PINS" "$pins_tool" "$stamp_tool" "$FUZE_ROOT/tools/check-engine.py" \
                "$FUZE_ROOT/tools/engine-notices.py" "$FUZE_ROOT"/tools/engine-notices/* \
                "$FUZE_ROOT/LICENSING.md" "$FUZE_ROOT/THIRD_PARTY_NOTICES.md" \
                go.mod go.sum include/fuzeengine.h "$patch" *.go; do
      case "$file" in (*_test.go) continue ;; esac
      digest="$(fuze_sha256 "$file")" || exit 1
      printf '%s %s\n' "$digest" "$(basename "$file")"
    done
  } | shasum -a 256 | awk '{print $1}'
)"
if [[ "$build" == 1 && "$initialize" == "0" && "$force" == "0" && "$run_tests" == "0" && -s "$library" && -s "$header" \
      && -s "$notices_dir/fuzeengine-NOTICES.txt" ]] \
    && cmp -s include/fuzeengine.h "$header" \
    && cmp -s "$patch" "$notices_dir/Xray-core-FuzeVPN.patch" \
    && cmp -s "$FUZE_ROOT/licenses/GPL-3.0.txt" "$notices_dir/GPL-3.0.txt" \
    && engine_stamp; then
  fuze_log "Go engine is up to date"
  exit 0
fi

# Every module of the build, verified against go.sum.
"$go" mod download \
  || fuze_die "Go modules are missing (an offline build needs tools/build-engine.sh --initialize first)"
"$go" mod verify >/dev/null

# go.mod must name exactly the pinned modules.
while read -r module version; do
  actual="$("$go" list -m -f '{{.Version}}' "$module")" || fuze_die "could not resolve $module"
  [[ "$actual" == "$version" ]] || fuze_die "go.mod requires $module $actual, pinned $version"
done <<<"$requirements"
[[ "$("$go" list -m -f '{{.Version}}' "$xray_module")" == "$xray_version" ]] \
  || fuze_die "go.mod does not pin $xray_module $xray_version"
amneziawg_version="$("$go" list -m -f '{{.Version}}' github.com/amnezia-vpn/amneziawg-go/v3)"
# THIRD_PARTY_NOTICES.md ships in the DMG: each of its engine rows must name
# the versions built.
xray_commit="${xray_version##*-}"
for mention in \
  "| amneziawg-go | \`github.com/amnezia-vpn/amneziawg-go/v3\` \`$amneziawg_version\`, built with Go $go_version for " \
  "| Xray-core | v$stealth_build (\`$xray_commit\`) " \
  "| Go runtime and standard library | Go $go_version | " \
  "(https://github.com/XTLS/Xray-core/tree/$xray_commit)"; do
  grep -qF -- "$mention" "$FUZE_ROOT/THIRD_PARTY_NOTICES.md" \
    || fuze_die "THIRD_PARTY_NOTICES.md does not have \"$mention\" (docs/development.md, Updating pinned toolchains)"
done
if [[ "$initialize" == "1" ]]; then
  for arch in arm64 amd64; do
    GOOS=darwin GOARCH=$arch CGO_ENABLED=1 "$go" list -test -deps -tags fuzevpn_xray_patched ./... >/dev/null
  done
  fuze_log "Go modules of the engine are ready in $GOMODCACHE"
  exit 0
fi

# Stage: the engine sources and a patched copy of the pinned Xray archive.
mkdir -p "$FUZE_ROOT/build"
stage="$(mktemp -d "$FUZE_ROOT/build/engine-stage.XXXXXX")"
cleanup() { rm -rf "${stage:?}"; }
trap cleanup EXIT

xray_zip="$("$go" mod download -json "$xray_module@$xray_version" | /usr/bin/python3 -I -c '
import json, sys
info = json.load(sys.stdin)
if info.get("Error") or not info.get("Zip"):
    sys.exit(1)
print(info["Zip"])
')" || fuze_die "could not locate $xray_module $xray_version in the module cache"
unzip -q "$xray_zip" -d "$stage/unpacked"
mv "$stage/unpacked/$xray_module@$xray_version" "$stage/xray"
rm -rf "$stage/unpacked"
chmod -R u+w "$stage/xray"

# Apply outside any repository (the ceiling stops Git from finding one
# above the stage), with paths relative to the stage and without
# line-ending conversion.
(
  cd "$stage"
  GIT_CEILING_DIRECTORIES="$(dirname "$stage")" \
    git -c core.autocrlf=false apply --unidiff-zero --directory=xray "$patch"
) || fuze_die "xray-macos.patch does not apply to $xray_module $xray_version"
/usr/bin/python3 -I "$pins_tool" "$FUZE_PINS" "$go" "$stage/xray" \
  || fuze_die "could not verify patched Xray files"

if [[ $# -gt 0 ]]; then
  # Keep first-party source paths under macos/engine for the analysis tools.
  # The alternate module and its matching .sum live only for this command.
  cp go.mod "$stage/engine.mod"
  cp go.sum "$stage/engine.sum"
  "$go" mod edit -modfile="$stage/engine.mod" -replace="$xray_module=$stage/xray"
  export PATH="$goroot/bin:$PATH" GOOS=darwin GOARCH="$go_host" CGO_ENABLED=1
  export GOFLAGS="-mod=readonly -tags=fuzevpn_xray_patched '-modfile=$stage/engine.mod'"
  export FUZE_XRAY_SOURCE="$stage/xray"
  /usr/bin/python3 -I -B "$FUZE_ROOT/tools/check-engine.py" sources "$FUZE_XRAY_SOURCE"
  "$@"
  exit 0
fi

for file in *.go; do
  case "$file" in *_test.go) [[ "$run_tests" == "1" ]] || continue ;; esac
  cp "$file" "$stage/"
done
cp go.mod go.sum "$stage/"
cp -R include "$stage/include"
cd "$stage"
# A relative replacement: the library embeds neither a build path nor the
# stage's random name.
"$go" mod edit -replace="$xray_module=./xray"

stamp_flags="-X main.stealthBuild=$stealth_build"
export CC="$cc"
# cmd/go splits these like a shell: quote the paths.
export CGO_CFLAGS="-O2 -isysroot '$sdk' -mmacosx-version-min=$deployment_target '-ffile-prefix-map=$stage=fuzeengine'"
export CGO_LDFLAGS="-isysroot '$sdk' -mmacosx-version-min=$deployment_target"
export MACOSX_DEPLOYMENT_TARGET="$deployment_target"

if [[ "$run_tests" == "1" ]]; then
  fuze_log "Testing the engine (darwin/$go_host, patched Xray $stealth_build)"
  GOOS=darwin GOARCH=$go_host CGO_ENABLED=1 "$go" vet -tags fuzevpn_xray_patched ./...
  # In a test binary the package under test keeps its import path.
  module="$(fuze_pin go_modules.module)"
  report="$FUZE_ROOT/build/engine-tests-$go_host.jsonl"
  # Concurrent --test-only invocations share no build lock. Check our own
  # stream, then publish the complete report in one rename, even on failure.
  events="$stage/events.jsonl"
  result=0
  GOOS=darwin GOARCH=$go_host CGO_ENABLED=1 "$go" test -race -count=1 -json \
    -tags fuzevpn_xray_patched -ldflags="-X $module.stealthBuild=$stealth_build" ./... > "$events" || result=$?
  /usr/bin/python3 -I -B "$FUZE_ROOT/tools/check-engine.py" tests "$module" < "$events" || result=$?
  if [[ "$result" != 0 ]]; then cat "$events" >&2; fi
  mv -f "$events" "$report"
  [[ "$result" == 0 ]] || fuze_die "patched engine tests failed"
  # Negative control: an absent linker stamp must fail the positive test
  # explicitly, even though the same test is skipped on unpatched modules.
  if GOOS=darwin GOARCH=$go_host CGO_ENABLED=1 "$go" test -race -count=1 \
      -tags fuzevpn_xray_patched -run '^TestStampedRelayLifecycle$' . > "$stage/unstamped.log" 2>&1 ||
      ! grep -Fq 'patched Xray requires a matching Stealth stamp' "$stage/unstamped.log"; then
    cat "$stage/unstamped.log" >&2
    fuze_die "the patched engine's missing-stamp control did not fail as expected"
  fi
  fuze_log "Patched engine race tests passed ($report)"
  [[ "$build" == "1" ]] || exit 0
fi

# A build that stops half-way must not leave a stamp that matches its inputs.
rm -f "$FUZE_NATIVE_DIR/lib/.fuzeengine.stamp"

# One c-archive per architecture, then one universal library.
work="$stage/out"
mkdir -p "$work"
slices=()
for arch in "${architectures[@]}"; do
  goarch="$(fuze_go_arch "$arch")"
  fuze_log "Building libfuzeengine.a for $arch"
  mkdir -p "$work/$arch"
  GOOS=darwin GOARCH=$goarch CGO_ENABLED=1 \
    CGO_CFLAGS="$CGO_CFLAGS -arch $arch" CGO_LDFLAGS="$CGO_LDFLAGS -arch $arch" \
    "$go" build -buildmode=c-archive -trimpath -buildvcs=false -tags fuzevpn_xray_patched \
    -ldflags="$stamp_flags" -o "$work/$arch/libfuzeengine.a" .
  [[ "$(lipo -archs "$work/$arch/libfuzeengine.a")" == "$arch" ]] \
    || fuze_die "libfuzeengine.a for $arch has the wrong architecture"
  slices+=("$work/$arch/libfuzeengine.a")
done
if [[ ${#slices[@]} -eq 1 ]]; then
  cp "${slices[0]}" "$work/libfuzeengine.a"
else
  lipo -create "${slices[@]}" -output "$work/libfuzeengine.a"
fi

# Every function of the committed header must be exported by every slice,
# and the header must compile and link against it as the extension does.
exports=()
while read -r name; do exports+=("$name"); done < <(
  /usr/bin/python3 -I - include/fuzeengine.h <<'PY'
import re, sys
text = re.sub(r"//[^\n]*|/\*.*?\*/", "", open(sys.argv[1]).read(), flags=re.S)
for name in sorted(set(re.findall(r"\b(fuze_[a-z_]+)\s*\(", text))):
    print(name)
PY
)
[[ ${#exports[@]} -eq 25 ]] || fuze_die "unexpected function list in fuzeengine.h"
cat > "$work/link-check.c" <<'C'
#include <stdio.h>
#include "fuzeengine.h"
int main(void) {
  void *const functions[] = {
    (void *)fuze_set_logger, (void *)fuze_engine_info, (void *)fuze_free, (void *)fuze_awg_start,
    (void *)fuze_wg_start, (void *)fuze_tunnel_status_get, (void *)fuze_tunnel_solicit,
    (void *)fuze_tunnel_path_changed, (void *)fuze_tunnel_woke, (void *)fuze_tunnel_stop, (void *)fuze_stealth_start,
    (void *)fuze_stealth_path_changed, (void *)fuze_stealth_stop, (void *)fuze_stop_all,
    (void *)fuze_tunnel_dns_exchange, (void *)fuze_dns_packet_build, (void *)fuze_dns_packet_reply,
    (void *)fuze_split_open, (void *)fuze_split_route, (void *)fuze_split_inbound,
    (void *)fuze_split_outbound, (void *)fuze_split_next, (void *)fuze_split_done,
    (void *)fuze_split_take, (void *)fuze_split_close,
  };
  fuze_set_logger(NULL, NULL);
  char *info = fuze_engine_info();
  if (!info) return 1;
  int result = puts(info);
  fuze_free(info);
  return functions[0] == 0 || result == EOF;
}
C
for arch in "${architectures[@]}"; do
  symbols="$(xcrun nm -gU -arch "$arch" "$work/libfuzeengine.a" 2>/dev/null)"
  for name in "${exports[@]}"; do
    grep -q " T _$name\$" <<<"$symbols" || fuze_die "libfuzeengine.a ($arch) does not export $name"
  done
  "$cc" -arch "$arch" -isysroot "$sdk" -mmacosx-version-min="$deployment_target" -Wall -Werror \
    -Iinclude "$work/link-check.c" "$work/libfuzeengine.a" \
    -framework CoreFoundation -framework Security -lresolv -o "$work/link-check-$arch" \
    || fuze_die "fuzeengine.h does not link against libfuzeengine.a ($arch)"
  if [[ "$(fuze_go_arch "$arch")" == "$go_host" ]]; then
    "$work/link-check-$arch" | /usr/bin/python3 -I -B "$FUZE_ROOT/tools/check-engine.py" info "$stealth_build" \
      || fuze_die "unverified Stealth version in libfuzeengine.a ($arch)"
  fi
done

# Notices of everything linked: Go, every module, and the Xray changes.
# tools/engine-notices.py collects the licence files of every linked package
# (up to its module root), stops on a GPL, AGPL or unlisted LGPL module, and
# prints the copyright notices of linked files, standard library included,
# that neither the Go LICENSE nor a licence file of their module names, and
# the licences of code adapted from other projects, as
# tools/engine-notices/review.json lists them. It also stops on a comment,
# raw string or embedded file with a line that says it adapts code and,
# within three lines of it in the same comment or text, a link to another
# project, and on an embedded file that is not text, until the review
# records them. A module under the GNU LGPL (github.com/juju/ratelimit,
# through REALITY) needs a prominent notice and copies of the GNU GPL and
# LGPL: its static-linking exception waives only sections 4d and 4e of
# LGPL-3.0, not 4a and 4b.
for arch in "${architectures[@]}"; do
  GOOS=darwin GOARCH="$(fuze_go_arch "$arch")" CGO_ENABLED=1 "$go" list -deps -tags fuzevpn_xray_patched \
    -json=ImportPath,Dir,Module,Standard,GoFiles,CgoFiles,SFiles,HFiles,CFiles,CXXFiles,MFiles,FFiles,SysoFiles,SwigFiles,SwigCXXFiles,EmbedFiles \
    . > "$work/deps-$arch.json" || fuze_die "go list failed for the $arch engine"
done
{
  printf 'libfuzeengine.a includes amneziawg-go %s, Xray-core %s (%s) and the Go %s runtime.\n' \
    "$amneziawg_version" "$stealth_build" "$xray_version" "$go_version"
  printf 'FuzeVPN changes to Xray-core: Xray-core-FuzeVPN.patch (macos/engine/xray-macos.patch).\n'
  printf 'Parts of the engine tunnel code (tunnel.go, stats.go) are adapted from amneziawg-windows,\n'
  printf 'Copyright (C) 2019-2021 WireGuard LLC, under the MIT licence printed with amneziawg-go below.\n'
} > "$work/notices-intro.txt"
deps=()
for arch in "${architectures[@]}"; do deps+=("$work/deps-$arch.json"); done
mkdir -p "$work/notices"
/usr/bin/python3 -I -B "$FUZE_ROOT/tools/engine-notices.py" --root "$FUZE_ROOT" \
  --review "$FUZE_ROOT/tools/engine-notices/review.json" --go-license "$goroot/LICENSE" \
  --go-version "$go_version" --intro "$work/notices-intro.txt" \
  --output "$work/notices/fuzeengine-NOTICES.txt" "${deps[@]}" \
  || fuze_die "the notices of the Go engine are incomplete (see above)"
cp "$patch" "$work/notices/Xray-core-FuzeVPN.patch"
cp "$FUZE_ROOT/licenses/GPL-3.0.txt" "$work/notices/GPL-3.0.txt"
# Replaced only once complete: a failed check keeps the previous notices.
mkdir -p "$notices_dir"
for notice in "$work/notices"/*; do
  destination="$notices_dir/${notice##*/}"
  [[ ! -d "$destination" && ! -L "$destination" ]] || fuze_die "invalid native notice $destination"
  mv "$notice" "$destination"
done

mkdir -p "$(dirname "$library")" "$(dirname "$header")"
cp "$work/libfuzeengine.a" "$library.partial"
mv "$library.partial" "$library"
cp include/fuzeengine.h "$header"
engine_stamp --write
fuze_log "libfuzeengine.a ($(lipo -archs "$library")) and fuzeengine.h in $FUZE_NATIVE_DIR"
