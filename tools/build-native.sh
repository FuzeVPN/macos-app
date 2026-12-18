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
want_engine=1
want_openvpn=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-xcode) from_xcode=1 ;;
    --engine-only) want_openvpn=0 ;;
    --openvpn-only) want_engine=0 ;;
    --clean) rm -rf "$FUZE_NATIVE_DIR" ;;
    *) fuze_die "unknown option $1" ;;
  esac
  shift
done

if [[ "$from_xcode" == "1" && "${FUZE_OPENVPN:-YES}" != "YES" ]]; then
  want_openvpn=0
fi

mkdir -p "$FUZE_NATIVE_DIR/lib" "$FUZE_NATIVE_DIR/include"

if [[ "$want_engine" == "1" ]]; then
  bash "$FUZE_ROOT/tools/build-engine.sh"
fi
if [[ "$want_openvpn" == "1" ]]; then
  bash "$FUZE_ROOT/tools/build-openvpn-deps.sh"
fi
