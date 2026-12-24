#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Verifies a built FuzeVPN.app: bundle identifiers, the embedded packet tunnel
# system extension (provider class, Mach service name, same version and build
# as the application), universal architectures, the macOS 13.0 deployment
# target and, for a signed build, OpenVPN in the extension, the Developer ID
# signatures of the application, the extension and every nested framework
# (secure timestamp, same team), the hardened runtime, the entitlements, the
# application group and the provisioning profiles.
#
# Usage: tools/check-bundle.sh <FuzeVPN.app> [--signed] [--team <team id>]
#                              [--notarized]
#   --signed      require a Developer ID signature (otherwise any or no
#                 signature is accepted and only reported)
#   --team        the expected TeamIdentifier of every signature
#   --notarized   also require a stapled notarization ticket and a Gatekeeper
#                 assessment of "Notarized Developer ID"

source "$(dirname "$0")/lib/common.sh"

app=""
signed=0
team=""
notarized=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --signed) signed=1 ;;
    --team) shift; team="${1:-}" ;;
    --notarized) notarized=1; signed=1 ;;
    -*) fuze_die "unknown option $1" ;;
    *) [[ -z "$app" ]] || fuze_die "only one application bundle can be checked"; app="$1" ;;
  esac
  shift
done
[[ -n "$app" ]] || fuze_die "usage: tools/check-bundle.sh <FuzeVPN.app> [--signed] [--team <id>] [--notarized]"
[[ -d "$app" ]] || fuze_die "$app is not an application bundle"
fuze_require plutil lipo otool codesign

bundle_id="$(fuze_pin macos.bundle_identifier)"
tunnel_id="$(fuze_pin macos.tunnel_bundle_identifier)"
deployment_target="$(fuze_pin macos.deployment_target)"
extension="$app/Contents/Library/SystemExtensions/$tunnel_id.systemextension"

plist_value() { plutil -extract "$2" raw -o - "$1/Contents/Info.plist"; }

[[ -d "$extension" ]] || fuze_die "the system extension is missing: $extension"
for bundle in "$app" "$extension"; do
  plutil -lint "$bundle/Contents/Info.plist" >/dev/null || fuze_die "invalid Info.plist in $bundle"
done
[[ "$(plist_value "$app" CFBundleIdentifier)" == "$bundle_id" ]] || fuze_die "unexpected application identifier"
[[ "$(plist_value "$extension" CFBundleIdentifier)" == "$tunnel_id" ]] || fuze_die "unexpected extension identifier"
[[ "$(plist_value "$app" LSMinimumSystemVersion)" == "$deployment_target" ]] || fuze_die "unexpected application LSMinimumSystemVersion"
provider="$(plutil -extract 'NetworkExtension.NEProviderClasses.com\.apple\.networkextension\.packet-tunnel' raw -o - "$extension/Contents/Info.plist" 2>/dev/null || true)"
if [[ -z "$provider" ]]; then
  # Older plutil versions do not support escaped key paths.
  provider="$(/usr/libexec/PlistBuddy -c 'Print :NetworkExtension:NEProviderClasses:com.apple.networkextension.packet-tunnel' "$extension/Contents/Info.plist")"
fi
[[ "$provider" == "FuzeTunnel.PacketTunnelProvider" ]] || fuze_die "unexpected packet tunnel provider class: $provider"

# macOS replaces an active extension only when its version or build differs:
# both bundles carry the version of pubspec.yaml.
for key in CFBundleShortVersionString CFBundleVersion; do
  app_value="$(plist_value "$app" "$key")"
  extension_value="$(plist_value "$extension" "$key")"
  [[ -n "$app_value" && "$app_value" == "$extension_value" ]] \
    || fuze_die "$key differs between the application ($app_value) and the extension ($extension_value)"
done
mach_service="$(/usr/libexec/PlistBuddy -c 'Print :NetworkExtension:NEMachServiceName' "$extension/Contents/Info.plist" 2>/dev/null || true)"
[[ "$mach_service" == *".$bundle_id.tunnel" ]] || fuze_die "unexpected NEMachServiceName of the extension: $mach_service"

binaries=("$app/Contents/MacOS/$(plist_value "$app" CFBundleExecutable)"
          "$extension/Contents/MacOS/$(plist_value "$extension" CFBundleExecutable)")
expected_archs="$(fuze_pin macos.archs | /usr/bin/python3 -I -c 'import json,sys;print(" ".join(sorted(json.load(sys.stdin))))')"
for binary in "${binaries[@]}"; do
  [[ -f "$binary" ]] || fuze_die "missing executable $binary"
  archs="$(lipo -archs "$binary" | tr ' ' '\n' | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//')"
  [[ "$archs" == "$expected_archs" ]] || fuze_die "$binary has architectures '$archs', expected '$expected_archs'"
  # Each slice has its own deployment target.
  for arch in $expected_archs; do
    minos="$(otool -arch "$arch" -l "$binary" | awk '/LC_BUILD_VERSION/{found=1} found && $1=="minos"{print $2; found=0}')"
    [[ "$minos" == "$deployment_target" ]] \
      || fuze_die "the $arch slice of $binary has deployment target '$minos', expected $deployment_target"
  done
done
fuze_log "Bundle layout, architectures ($expected_archs) and deployment target $deployment_target verified"

if [[ "$signed" != "1" ]]; then
  if codesign --verify --deep --strict "$app" >/dev/null 2>&1; then
    fuze_log "Unsigned check: the bundle has a valid (ad hoc or development) signature"
  else
    fuze_log "Unsigned check: the bundle has no valid signature (expected for CODE_SIGNING_ALLOWED=NO builds)"
  fi
  exit 0
fi

# Building without OpenVPN is a development option.
[[ "$(plist_value "$extension" FuzeOpenVpnEnabled)" == "YES" ]] \
  || fuze_die "signed builds include OpenVPN: remove FUZE_OPENVPN from macos/Configs/Signing.local.xcconfig and build again"

codesign --verify --deep --strict --verbose=2 "$app" || fuze_die "the application signature is invalid"
for bundle in "$app" "$extension"; do
  details="$(codesign --display --verbose=4 "$bundle" 2>&1)"
  grep -q '^Authority=Developer ID Application: ' <<<"$details" || fuze_die "$bundle is not signed with a Developer ID Application certificate"
  grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]*\(.*runtime.*\)' <<<"$details" || fuze_die "$bundle is not signed with the hardened runtime"
  grep -q '^Timestamp=' <<<"$details" || fuze_die "$bundle has no secure timestamp"
  actual_team="$(sed -n 's/^TeamIdentifier=//p' <<<"$details")"
  if [[ -n "$team" && "$actual_team" != "$team" ]]; then
    fuze_die "$bundle is signed by team $actual_team, expected $team"
  fi
  [[ -f "$bundle/Contents/embedded.provisionprofile" ]] || fuze_die "$bundle has no embedded provisioning profile"
done
app_team="$(codesign --display --verbose=2 "$app" 2>&1 | sed -n 's/^TeamIdentifier=//p')"

# Nested code copied by the Flutter embedding (frameworks, libraries): the
# same Developer ID team and a secure timestamp, or notarization fails.
if [[ -d "$app/Contents/Frameworks" ]]; then
  while IFS= read -r -d '' nested; do
    details="$(codesign --display --verbose=4 "$nested" 2>&1)" || fuze_die "$nested is not signed"
    grep -q '^Authority=Developer ID Application: ' <<<"$details" || fuze_die "$nested is not signed with a Developer ID Application certificate"
    grep -q '^Timestamp=' <<<"$details" || fuze_die "$nested has no secure timestamp"
    [[ "$(sed -n 's/^TeamIdentifier=//p' <<<"$details")" == "$app_team" ]] || fuze_die "$nested is signed by another team"
  done < <(find "$app/Contents/Frameworks" \( -name '*.framework' -o -name '*.dylib' \) -print0)
fi

app_entitlements="$(codesign --display --entitlements - --xml "$app" 2>/dev/null)"
extension_entitlements="$(codesign --display --entitlements - --xml "$extension" 2>/dev/null)"
grep -q 'com.apple.developer.system-extension.install' <<<"$app_entitlements" || fuze_die "the application lacks the system extension install entitlement"
for entitlements in "$app_entitlements" "$extension_entitlements"; do
  grep -q 'packet-tunnel-provider-systemextension' <<<"$entitlements" || fuze_die "a bundle lacks the packet-tunnel-provider-systemextension entitlement"
  grep -q 'com.apple.security.application-groups' <<<"$entitlements" || fuze_die "a bundle lacks its application group"
  if grep -q 'com.apple.security.get-task-allow' <<<"$entitlements"; then
    fuze_die "a release bundle must not carry get-task-allow"
  fi
done
# The extension's Mach service name must lie in an application group that
# both bundles hold: <Team ID>.com.fuzevpn.mac.
for entitlements in "$app_entitlements" "$extension_entitlements"; do
  /usr/bin/python3 -I -c '
import plistlib, sys
groups = plistlib.loads(sys.stdin.buffer.read()).get("com.apple.security.application-groups", [])
team, bundle_id, service = sys.argv[1:4]
expected = team + "." + bundle_id
sys.exit(0 if expected in groups and service == expected + ".tunnel" else 1)
' "$app_team" "$bundle_id" "$mach_service" <<<"$entitlements" \
    || fuze_die "the application group or the extension Mach service does not match team $app_team"
done
fuze_log "Developer ID signatures, hardened runtime and entitlements verified"

if [[ "$notarized" == "1" ]]; then
  xcrun stapler validate "$app" || fuze_die "no valid notarization ticket is stapled to $app"
  assessment="$(spctl --assess --type execute --verbose=4 "$app" 2>&1)" || fuze_die "Gatekeeper rejects $app: $assessment"
  grep -q 'source=Notarized Developer ID' <<<"$assessment" || fuze_die "Gatekeeper does not report a notarized Developer ID application: $assessment"
  fuze_log "Notarization ticket and Gatekeeper assessment verified"
fi
