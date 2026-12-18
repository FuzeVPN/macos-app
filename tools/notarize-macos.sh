#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Notarizes and staples a signed build produced by tools/build-macos.sh:
#
#   1. checks the Developer ID signatures (tools/check-bundle.sh --signed);
#   2. submits FuzeVPN.app (zipped with ditto) with notarytool --wait, then
#      staples and validates the ticket;
#   3. recreates and signs the DMG around the stapled application;
#   4. submits the DMG, staples and validates it;
#   5. runs the Gatekeeper assessments (spctl) of the application and the
#      DMG and rewrites SHA256SUMS.
#
# The notarization logs are kept in build/notarization/.
#
# Usage: tools/notarize-macos.sh <dist/macos/<version>> [options]
#
# Credentials, in this order:
#   --keychain-profile <name>   a profile saved with
#                               `xcrun notarytool store-credentials`
#                               (also FUZE_NOTARY_KEYCHAIN_PROFILE)
#   App Store Connect API key:  NOTARY_API_KEY_PATH (the .p8 file),
#                               NOTARY_API_KEY_ID, NOTARY_API_ISSUER_ID
# Options:
#   --keychain <path>           keychain holding the notarytool profile
#   --team <team id>            expected TeamIdentifier of the signatures
#   --timeout <duration>        notarytool --timeout (default 2h)

source "$(dirname "$0")/lib/common.sh"

directory=""
profile="${FUZE_NOTARY_KEYCHAIN_PROFILE:-}"
keychain=""
team=""
timeout="2h"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --keychain-profile) shift; profile="${1:-}" ;;
    --keychain) shift; keychain="${1:-}" ;;
    --team) shift; team="${1:-}" ;;
    --timeout) shift; timeout="${1:-}" ;;
    -h|--help) sed -n '4,/^$/{s/^# \{0,1\}//;p;}' "$0"; exit 0 ;;
    -*) fuze_die "unknown option $1" ;;
    *) [[ -z "$directory" ]] || fuze_die "only one output directory can be notarized"; directory="$1" ;;
  esac
  shift
done
[[ -n "$directory" && -d "$directory" ]] || fuze_die "usage: tools/notarize-macos.sh <dist/macos/<version>> [options]"
[[ "$(uname -s)" == "Darwin" ]] || fuze_die "notarization requires macOS"
fuze_require xcrun ditto codesign spctl shasum

directory="$(cd "$directory" && pwd)"
app_name="$(fuze_pin macos.app_name)"
app="$directory/$app_name.app"
[[ -d "$app" ]] || fuze_die "missing $app; run tools/build-macos.sh first"

auth=()
if [[ -n "$profile" ]]; then
  auth=(--keychain-profile "$profile")
  [[ -n "$keychain" ]] && auth+=(--keychain "$keychain")
elif [[ -n "${NOTARY_API_KEY_PATH:-}" ]]; then
  [[ -f "$NOTARY_API_KEY_PATH" ]] || fuze_die "NOTARY_API_KEY_PATH does not name a file"
  [[ -n "${NOTARY_API_KEY_ID:-}" ]] || fuze_die "NOTARY_API_KEY_ID is required with NOTARY_API_KEY_PATH"
  auth=(--key "$NOTARY_API_KEY_PATH" --key-id "$NOTARY_API_KEY_ID")
  # The issuer is omitted only for individual API keys.
  [[ -n "${NOTARY_API_ISSUER_ID:-}" ]] && auth+=(--issuer "$NOTARY_API_ISSUER_ID")
else
  fuze_die "no notarization credentials: use --keychain-profile or NOTARY_API_KEY_PATH, NOTARY_API_KEY_ID and NOTARY_API_ISSUER_ID"
fi

logs="$FUZE_ROOT/build/notarization"
work="$(mktemp -d "${TMPDIR:-/tmp}/fuzevpn-notarize.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$logs"

check_arguments=("$app" --signed)
[[ -n "$team" ]] && check_arguments+=(--team "$team")
bash "$FUZE_ROOT/tools/check-bundle.sh" "${check_arguments[@]}"

# notarize <file>: submits, waits, keeps the log, fails unless Accepted.
notarize() {
  local file="$1" result id status
  fuze_log "Submitting $(basename "$file") for notarization"
  result="$(xcrun notarytool submit "$file" "${auth[@]}" --wait --timeout "$timeout" --output-format json)" || true
  id="$(/usr/bin/python3 -I -c 'import json,sys
try: print(json.loads(sys.stdin.read()).get("id",""))
except Exception: print("")' <<<"$result")"
  status="$(/usr/bin/python3 -I -c 'import json,sys
try: print(json.loads(sys.stdin.read()).get("status",""))
except Exception: print("")' <<<"$result")"
  [[ -n "$id" ]] || fuze_die "notarytool did not accept the submission: $result"
  xcrun notarytool log "$id" "${auth[@]}" "$logs/$id.json" >/dev/null 2>&1 || true
  if [[ "$status" != "Accepted" ]]; then
    fuze_die "notarization of $(basename "$file") ended with status '$status' (submission $id, log: $logs/$id.json)"
  fi
  fuze_log "Accepted: submission $id (log: $logs/$id.json)"
}

# 1-2. Application.
ditto -c -k --sequesterRsrc --keepParent "$app" "$work/$app_name.zip"
notarize "$work/$app_name.zip"
xcrun stapler staple "$app"
xcrun stapler validate "$app"
check_arguments+=(--notarized)
bash "$FUZE_ROOT/tools/check-bundle.sh" "${check_arguments[@]}"

# 3. DMG around the stapled application, signed with the same identity.
bash "$FUZE_ROOT/tools/build-macos.sh" --signed --package-only "$directory"
dmg=""
for candidate in "$directory"/*.dmg; do
  [[ -e "$candidate" ]] || continue
  [[ -z "$dmg" ]] || fuze_die "more than one DMG in $directory"
  dmg="$candidate"
done
[[ -n "$dmg" ]] || fuze_die "no DMG was created in $directory"
case "$dmg" in *-unsigned.dmg) fuze_die "the DMG was not signed" ;; esac

# 4. DMG.
notarize "$dmg"
xcrun stapler staple "$dmg"
xcrun stapler validate "$dmg"

# 5. Gatekeeper, then the checksums of the final bytes.
assessment="$(spctl --assess --type open --context context:primary-signature --verbose=4 "$dmg" 2>&1)" \
  || fuze_die "Gatekeeper rejects $dmg: $assessment"
grep -q 'source=Notarized Developer ID' <<<"$assessment" \
  || fuze_die "Gatekeeper does not report a notarized Developer ID disk image: $assessment"
(cd "$directory" && rm -f SHA256SUMS && shasum -a 256 -- *.dmg > SHA256SUMS)
fuze_log "Notarized and stapled: $dmg"
cat "$directory/SHA256SUMS"
