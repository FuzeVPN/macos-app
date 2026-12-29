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
source "$FUZE_ROOT/tools/lib/signing.sh"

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

expected_archs="$(fuze_pin macos.archs | /usr/bin/python3 -I -c 'import json,sys;print(" ".join(sorted(json.load(sys.stdin))))')"
runner="$app/Contents/MacOS/$(plist_value "$app" CFBundleExecutable)"
tunnel="$extension/Contents/MacOS/$(plist_value "$extension" CFBundleExecutable)"
/usr/bin/python3 -I "$FUZE_ROOT/tools/check-mach-o.py" "$app" "$runner" "$tunnel" "$deployment_target" "$expected_archs"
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
fuze_require security shasum
work="$(mktemp -d "${TMPDIR:-/tmp}/fuzevpn-check.XXXXXX")"
trap 'rm -rf "$work"' EXIT
for bundle in "$app" "$extension"; do
  details="$(codesign --display --verbose=4 "$bundle" 2>&1)"
  grep -q '^Authority=Developer ID Application: ' <<<"$details" || fuze_die "$bundle is not signed with a Developer ID Application certificate"
  grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]*\(.*runtime.*\)' <<<"$details" || fuze_die "$bundle is not signed with the hardened runtime"
  grep -q '^Timestamp=' <<<"$details" || fuze_die "$bundle has no secure timestamp"
  actual_team="$(sed -n 's/^TeamIdentifier=//p' <<<"$details")"
  [[ "$actual_team" =~ ^[A-Z0-9]{10}$ ]] || fuze_die "$bundle has no valid team identifier"
  if [[ -z "$team" ]]; then
    team="$actual_team"
  elif [[ "$actual_team" != "$team" ]]; then
    fuze_die "$bundle is signed by team $actual_team, expected $team"
  fi
  if [[ "$bundle" == "$app" ]]; then
    identifier="$bundle_id"
    source_plist="$FUZE_ROOT/macos/Runner/Release.entitlements"
  else
    identifier="$tunnel_id"
    source_plist="$FUZE_ROOT/macos/PacketTunnel/PacketTunnel.entitlements"
  fi
  profile="$bundle/Contents/embedded.provisionprofile"
  [[ -f "$profile" ]] || fuze_die "$bundle has no embedded provisioning profile"
  security cms -D -i "$profile" > "$work/profile.plist" || fuze_die "cannot decode $profile"
  codesign --display --entitlements - --xml "$bundle" > "$work/signed.plist" 2>/dev/null \
    || fuze_die "cannot read the signed entitlements of $bundle"
  certificate="$(signing_certificate_of "$bundle")"
  /usr/bin/python3 -I "$FUZE_ROOT/tools/signing-profile.py" --profile "$work/profile.plist" \
    --name "$profile" --team "$team" --bundle "$identifier" --certificate "$certificate" \
    --entitlements "$source_plist" --verify "$work/signed.plist" "$bundle_id"
done
[[ "$mach_service" == "$team.$bundle_id.tunnel" ]] \
  || fuze_die "the extension Mach service does not match team $team"

# Nested code copied by the Flutter embedding (frameworks, libraries): the
# same Developer ID team and a secure timestamp, or notarization fails.
if [[ -d "$app/Contents/Frameworks" ]]; then
  while IFS= read -r -d '' nested; do
    details="$(codesign --display --verbose=4 "$nested" 2>&1)" || fuze_die "$nested is not signed"
    grep -q '^Authority=Developer ID Application: ' <<<"$details" || fuze_die "$nested is not signed with a Developer ID Application certificate"
    grep -q '^Timestamp=' <<<"$details" || fuze_die "$nested has no secure timestamp"
    [[ "$(sed -n 's/^TeamIdentifier=//p' <<<"$details")" == "$team" ]] || fuze_die "$nested is signed by another team"
  done < <(find "$app/Contents/Frameworks" \( -name '*.framework' -o -name '*.dylib' \) -print0)
fi

fuze_log "Developer ID signatures, hardened runtime and entitlements verified"

if [[ "$notarized" == "1" ]]; then
  xcrun stapler validate "$app" || fuze_die "no valid notarization ticket is stapled to $app"
  assessment="$(spctl --assess --type execute --verbose=4 "$app" 2>&1)" || fuze_die "Gatekeeper rejects $app: $assessment"
  grep -q 'source=Notarized Developer ID' <<<"$assessment" || fuze_die "Gatekeeper does not report a notarized Developer ID application: $assessment"
  fuze_log "Notarization ticket and Gatekeeper assessment verified"
fi
