#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Checks the Xcode used for macOS builds against tools/dependency-pins.json.
# A full Xcode is required: the packet tunnel system extension, its
# entitlements and the hosted XCTest bundle cannot be built with the command
# line tools alone.
#
# Options:
#   --exact    require the pinned version and build (CI and releases)
#   --select   first select the pinned Xcode path with sudo xcode-select
#              (GitHub-hosted runners keep several Xcode versions)

source "$(dirname "$0")/lib/common.sh"

exact=0
select=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --exact) exact=1 ;;
    --select) select=1 ;;
    *) fuze_die "unknown option $1" ;;
  esac
  shift
done

[[ "$(uname -s)" == "Darwin" ]] || fuze_die "Xcode is only available on macOS"

pinned_version="$(fuze_pin xcode.version)"
pinned_build="$(fuze_pin xcode.build)"
minimum="$(fuze_pin xcode.minimum)"

if [[ "$select" == "1" ]]; then
  path="$(fuze_pin xcode.path)"
  [[ -d "$path" ]] || fuze_die "the pinned Xcode is not installed at $path"
  sudo xcode-select --switch "$path"
fi

developer_dir="$(xcode-select --print-path 2>/dev/null || true)"
[[ -n "$developer_dir" ]] || fuze_die "no Xcode is selected; install Xcode and run xcode-select --switch"
case "$developer_dir" in
  */CommandLineTools*)
    fuze_die "the command line tools are selected ($developer_dir); select a full Xcode with: sudo xcode-select --switch /Applications/Xcode.app" ;;
esac

output="$(xcodebuild -version 2>/dev/null)" || fuze_die "xcodebuild failed; run: sudo xcodebuild -runFirstLaunch"
version="$(printf '%s\n' "$output" | sed -n 's/^Xcode \(.*\)$/\1/p' | head -n 1)"
build="$(printf '%s\n' "$output" | sed -n 's/^Build version \(.*\)$/\1/p' | head -n 1)"
[[ -n "$version" && -n "$build" ]] || fuze_die "could not read the Xcode version from: $output"

if [[ "$exact" == "1" ]]; then
  [[ "$version" == "$pinned_version" && "$build" == "$pinned_build" ]] \
    || fuze_die "Xcode $pinned_version ($pinned_build) is required; found $version ($build) at $developer_dir"
else
  /usr/bin/python3 -I - "$version" "$minimum" <<'PY' || fuze_die "Xcode $minimum or later is required; found $version"
import sys
def parts(text):
    return [int(p) for p in text.split(".") if p.isdigit()]
sys.exit(0 if parts(sys.argv[1]) >= parts(sys.argv[2]) else 1)
PY
  if [[ "$version" != "$pinned_version" || "$build" != "$pinned_build" ]]; then
    printf 'warning: releases are built with Xcode %s (%s); found %s (%s)\n' \
      "$pinned_version" "$pinned_build" "$version" "$build" >&2
  fi
fi

xcodebuild -license check >/dev/null 2>&1 \
  || fuze_die "the Xcode license is not accepted; run: sudo xcodebuild -license accept"
xcrun --sdk macosx --show-sdk-path >/dev/null 2>&1 \
  || fuze_die "the macOS SDK of the selected Xcode is unavailable"

fuze_log "Xcode $version ($build) at $developer_dir"
