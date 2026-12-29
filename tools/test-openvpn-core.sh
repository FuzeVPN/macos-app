#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Builds and runs third_party/openvpn3-core/fuzevpn-patches/tests/
# remote_cert_tls_test.cpp for this Mac, against the vendored OpenVPN 3 Core
# and the native dependencies of tools/build-openvpn-deps.sh: real TLS
# handshakes that must refuse a server certificate without the TLS server role
# (remote-cert-tls server) or for another name (verify-x509-name). Run it
# after every update of the Core or of OpenSSL; CI runs it.
#
# macos/TunnelTests checks that the profile of the extension carries both
# directives.

source "$(dirname "$0")/lib/common.sh"

case "${1:-}" in
  "") ;;
  -h|--help) sed -n '4,/^$/{s/^# \{0,1\}//;p;}' "$0"; exit 0 ;;
  *) fuze_die "unknown option $1" ;;
esac
[[ "$(uname -s)" == "Darwin" ]] || fuze_die "the test links the macOS build of the OpenVPN dependencies"
fuze_require xcrun

core="$FUZE_ROOT/third_party/openvpn3-core"
fuze_lock_native
fuze_prepare_native_output "$FUZE_NATIVE_DIR" read
for library in ssl crypto lz4 fmt; do
  [[ -f "$FUZE_NATIVE_DIR/lib/lib$library.a" ]] || fuze_die "lib$library.a is missing: run tools/build-native.sh"
done

work="$(mktemp -d "${TMPDIR:-/tmp}/fuzevpn-core-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# The Core definitions of macos/PacketTunnel/Configs/PacketTunnel.xcconfig.
xcrun --sdk macosx clang++ -std=c++20 -O1 -arch "$(fuze_host_arch)" \
  "-mmacosx-version-min=$(fuze_deployment_target)" \
  -DUSE_OPENSSL=1 -DUSE_ASIO=1 -DASIO_STANDALONE=1 -DASIO_NO_DEPRECATED=1 -DHAVE_LZ4=1 \
  -DUSE_TUN_BUILDER=1 -DOPENVPN_CORE_API_VISIBILITY_HIDDEN=1 \
  -isystem "$FUZE_NATIVE_DIR/include" -isystem "$core" \
  "$core/fuzevpn-patches/tests/remote_cert_tls_test.cpp" -o "$work/remote_cert_tls_test" \
  "-L$FUZE_NATIVE_DIR/lib" -lssl -lcrypto -llz4 -lfmt \
  -framework CoreFoundation -framework CoreServices -framework IOKit \
  -framework Security -framework SystemConfiguration
"$work/remote_cert_tls_test"
