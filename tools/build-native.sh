#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Builds the native engines linked into the packet tunnel system extension:
#
#   build/macos-native/lib/libfuzeengine.a     Go engine (WireGuard, AmneziaWG,
#                                             Stealth/Xray, probes)
#   build/macos-native/include/fuzeengine.h
#   build/macos-native/lib/lib{ssl,crypto,lz4}.a   OpenVPN 3 Core dependencies
#   build/macos-native/include/{openssl,asio,lz4*}
#
# Each library is a universal archive for the requested architectures.
# Called by the "Build native engines" phase of the PacketTunnel target
# (--from-xcode) and by tools/build-macos.sh. Re-running is cheap: every step
# is skipped when its stamp matches the pinned inputs.
#
# Options:
#   --from-xcode     use Xcode's ARCHS and skip work already done
#   --engine-only    build the Go engine only
#   --openvpn-only   build the OpenVPN 3 Core dependencies only
#   --clean          remove build/macos-native first

source "$(dirname "$0")/lib/common.sh"

from_xcode=0
clean=0
want_engine=1
want_openvpn=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-xcode) from_xcode=1 ;;
    --engine-only) want_openvpn=0 ;;
    --openvpn-only) want_engine=0 ;;
    --clean) clean=1 ;;
    *) fuze_die "unknown option $1" ;;
  esac
  shift
done

[[ "$want_engine" == 1 || "$want_openvpn" == 1 ]] || fuze_die "choose only one of --engine-only and --openvpn-only"
if [[ "$from_xcode" == "1" && "${FUZE_OPENVPN:-YES}" != "YES" ]]; then
  want_openvpn=0
fi

[[ "$want_engine" == 1 || "$want_openvpn" == 1 ]] || fuze_die "no native library selected"
[[ "$(uname -s)" == Darwin ]] || fuze_die "the native engines are built on macOS"
fuze_architectures >/dev/null
if [[ "$from_xcode" == 1 ]]; then
  fuze_xcode_native_dir >/dev/null
fi

# Only a directory we created here belongs to --clean. In particular never
# adopt a pre-existing, unmarked directory just because a build used it.
native="$FUZE_ROOT/build/macos-native"
if [[ "$clean" == 1 ]]; then
  [[ "${FUZE_NATIVE_DIR%/}" == "$native" && ! -L "$FUZE_ROOT/build" && ! -L "$native" ]] \
    || fuze_die "--clean requires this checkout's build/macos-native directory without symbolic links"
fi
fuze_lock_native
(
  if [[ "$clean" == 1 && -e "$native" ]]; then
    [[ -d "$native" && "$(cd "$native" && pwd -P)" == "$(cd "$FUZE_ROOT" && pwd -P)/build/macos-native" ]] \
      || fuze_die "refusing to clean an unowned native directory: $native"
    fuze_prepare_native_output "$native" read
    rm -rf "$native"
  fi
  if [[ ! -e "$native" && ! -L "$FUZE_ROOT/build" && ! -L "$native" \
        && ( "${FUZE_NATIVE_DIR%/}" == "$native" || "$from_xcode" == 1 ) ]]; then
    fuze_prepare_native_output "$native"
  fi
)

if [[ "$want_engine" == "1" ]]; then
  if [[ "$from_xcode" == 1 ]]; then
    bash "$FUZE_ROOT/tools/build-engine.sh" --from-xcode
  else
    bash "$FUZE_ROOT/tools/build-engine.sh"
  fi
fi
if [[ "$want_openvpn" == "1" ]]; then
  if [[ "$from_xcode" == 1 ]]; then
    bash "$FUZE_ROOT/tools/build-openvpn-deps.sh" --from-xcode
  else
    bash "$FUZE_ROOT/tools/build-openvpn-deps.sh"
  fi
fi
