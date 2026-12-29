#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Signs an unsigned build with Developer ID, without Xcode and without
# building anything. The release workflow builds the application in a job that
# holds no secret, then runs this script in the job that holds the signing
# key: the build code of the dependencies never runs beside the key. On a
# release Mac, tools/build-macos.sh --signed builds and signs in one go.
#
#   1. checks the bundle (tools/check-bundle.sh) and picks the certificate;
#   2. checks both Developer ID provisioning profiles against the team, the
#      bundle identifiers, the certificate and the restricted entitlements
#      (tools/signing-profile.py), before anything is signed;
#   3. names the team in the Mach service of the extension and embeds the
#      profiles;
#   4. signs every framework, the system extension and the application with a
#      secure timestamp and the hardened runtime, with the entitlements of
#      macos/Runner/Release.entitlements and
#      macos/PacketTunnel/PacketTunnel.entitlements;
#   5. verifies the result (tools/check-bundle.sh --signed).
#
# Usage: tools/sign-macos.sh <dist/macos/<version>> --team <Team ID>
#          --app-profile <file> --tunnel-profile <file> [--identity <SHA-1>]
#
# The certificate is the only valid Developer ID Application identity of the
# keychain FUZE_SIGNING_KEYCHAIN (the keychain search list without it), or the
# one --identity names. Notarize the result with tools/notarize-macos.sh,
# which also makes the DMG.

source "$(dirname "$0")/lib/common.sh"
source "$FUZE_ROOT/tools/lib/signing.sh"

directory=""
team=""
app_profile=""
tunnel_profile=""
identity=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --team) shift; team="${1:-}" ;;
    --app-profile) shift; app_profile="${1:-}" ;;
    --tunnel-profile) shift; tunnel_profile="${1:-}" ;;
    --identity) shift; identity="${1:-}" ;;
    -h|--help) sed -n '4,/^$/{s/^# \{0,1\}//;p;}' "$0"; exit 0 ;;
    -*) fuze_die "unknown option $1 (see --help)" ;;
    *) [[ -z "$directory" ]] || fuze_die "only one output directory can be signed"; directory="$1" ;;
  esac
  shift
done
[[ -n "$directory" && -d "$directory" ]] || fuze_die "usage: tools/sign-macos.sh <dist/macos/<version>> --team <Team ID> --app-profile <file> --tunnel-profile <file>"
[[ "$team" =~ ^[A-Z0-9]{10}$ ]] || fuze_die "--team needs the 10-character Team ID"
for profile in "$app_profile" "$tunnel_profile"; do
  [[ -f "$profile" ]] || fuze_die "missing provisioning profile: ${profile:-give --app-profile and --tunnel-profile}"
done
[[ "$(uname -s)" == "Darwin" ]] || fuze_die "signing requires macOS"
fuze_require codesign security shasum xattr

app="$(cd "$directory" && pwd)/$(fuze_pin macos.app_name).app"
bundle_id="$(fuze_pin macos.bundle_identifier)"
tunnel_id="$(fuze_pin macos.tunnel_bundle_identifier)"
extension="$(tunnel_extension_of "$app")"

work="$(mktemp -d "${TMPDIR:-/tmp}/fuzevpn-sign.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# 1. Bundle and certificate.
bash "$FUZE_ROOT/tools/check-bundle.sh" "$app"
/usr/bin/python3 -I "$FUZE_ROOT/tools/release-material.py" "$directory"
if [[ -z "$identity" ]]; then
  # "  1) <SHA-1> "Developer ID Application: <name> (<team>)" (<problem>)".
  identities="$(security find-identity -p codesigning ${FUZE_SIGNING_KEYCHAIN:+"$FUZE_SIGNING_KEYCHAIN"} \
    | grep -Ev 'CSSMERR_TP_CERT_(EXPIRED|REVOKED)' \
    | sed -n 's/^ *[0-9]*) \([0-9A-Fa-f]\{40\}\) "Developer ID Application: .*$/\1/p' | sort -u)" || true
  [[ -n "$identities" ]] || fuze_die "no valid Developer ID Application identity (certificate and private key) in ${FUZE_SIGNING_KEYCHAIN:-the keychains}"
  [[ "$(wc -l <<<"$identities" | tr -d ' ')" == "1" ]] \
    || fuze_die "several valid Developer ID Application identities, choose one with --identity <SHA-1>: $(tr '\n' ' ' <<<"$identities")"
  identity="$identities"
fi
[[ "$identity" =~ ^[0-9A-Fa-f]{40}$ ]] || fuze_die "--identity needs the SHA-1 of the certificate (security find-identity -p codesigning)"

# 2. Profiles and entitlements.
# prepare_entitlements <profile> <bundle identifier> <source> <output>
prepare_entitlements() {
  local profile="$1" bundle="$2" source="$3" output="$4"
  security cms -D -i "$profile" > "$work/profile.plist" 2>/dev/null \
    || fuze_die "$(basename "$profile") is not a provisioning profile"
  /usr/bin/python3 -I "$FUZE_ROOT/tools/signing-profile.py" --profile "$work/profile.plist" \
    --name "$(basename "$profile")" --team "$team" --bundle "$bundle" --certificate "$identity" \
    --entitlements "$source" --output "$output"
}
prepare_entitlements "$app_profile" "$bundle_id" \
  "$FUZE_ROOT/macos/Runner/Release.entitlements" "$work/application.entitlements"
prepare_entitlements "$tunnel_profile" "$tunnel_id" \
  "$FUZE_ROOT/macos/PacketTunnel/PacketTunnel.entitlements" "$work/extension.entitlements"

# 3. What Xcode writes in a signed build (FUZE_APP_GROUP of
# macos/Configs/Common.xcconfig, embedded profiles).
/usr/libexec/PlistBuddy -c "Set :NetworkExtension:NEMachServiceName $team.$bundle_id.tunnel" \
  "$extension/Contents/Info.plist"
cp "$app_profile" "$app/Contents/embedded.provisionprofile"
cp "$tunnel_profile" "$extension/Contents/embedded.provisionprofile"
# codesign refuses some extended attributes (Finder information, quarantine).
xattr -cr "$app"

# 4-5.
sign_application "$app" "$identity" "$work/application.entitlements" "$work/extension.entitlements"
bash "$FUZE_ROOT/tools/check-bundle.sh" "$app" --signed --team "$team"
/usr/bin/python3 -I "$FUZE_ROOT/tools/release-material.py" "$directory" --resigned
fuze_log "Signed $app with certificate $identity"
fuze_log "Next: tools/notarize-macos.sh $directory"
