#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Notarizes and staples a signed build produced by tools/build-macos.sh or
# tools/sign-macos.sh:
#
#   1. checks the Developer ID signatures (tools/check-bundle.sh --signed);
#   2. submits FuzeVPN.app (zipped with ditto), waits for the result, then
#      staples and validates the ticket;
#   3. recreates and signs the DMG around the stapled application;
#   4. submits the DMG, staples and validates it;
#   5. runs the Gatekeeper assessments (spctl) of the application and the
#      DMG and rewrites SHA256SUMS.
#
# The notarization logs are kept in build/notarization/.
#
# Apple holds some submissions for hours or days, more often the first ones of
# an application. After --timeout the script stops, but the submission goes
# on: keep the output directory unchanged and run the same command again later
# with --resume <submission id>. Nothing is built, signed or submitted twice.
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
#   --timeout <duration>        how long to wait for each submission, such as
#                               30m or 48h (default 2h)
#   --resume <submission id>    wait for this submission of an earlier run,
#                               the application or the DMG, instead of
#                               submitting again

source "$(dirname "$0")/lib/common.sh"

directory=""
profile="${FUZE_NOTARY_KEYCHAIN_PROFILE:-}"
keychain=""
team=""
timeout="2h"
resume=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --keychain-profile) shift; profile="${1:-}" ;;
    --keychain) shift; keychain="${1:-}" ;;
    --team) shift; team="${1:-}" ;;
    --timeout) shift; timeout="${1:-}" ;;
    --resume)
      shift; resume="${1:-}"
      [[ -n "$resume" ]] || fuze_die "--resume needs a submission identifier" ;;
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

# json_field <name>: prints a field of the JSON object on standard input.
json_field() {
  /usr/bin/python3 -I -c 'import json, sys
try: print(json.load(sys.stdin).get(sys.argv[1]) or "")
except Exception: print("")' "$1"
}

# submission_field <submission id> <name>: asks Apple about a submission.
submission_field() {
  { xcrun notarytool info "$1" "${auth[@]}" --output-format json || true; } | json_field "$2"
}

# notarize <file> [<submission id>]: submits the file, or takes up the given
# submission of the same file, waits, keeps the log, fails unless Accepted.
notarize() {
  local file="$1" id="${2:-}" result status
  if [[ -z "$id" ]]; then
    fuze_log "Submitting $(basename "$file") for notarization"
    result="$(xcrun notarytool submit "$file" "${auth[@]}" --output-format json)" || true
    id="$(json_field id <<<"$result")"
    [[ -n "$id" ]] || fuze_die "notarytool did not accept the submission: $result"
  fi
  fuze_log "Waiting for submission $id of $(basename "$file") (at most $timeout)"
  xcrun notarytool wait "$id" "${auth[@]}" --timeout "$timeout" >&2 || true
  status="$(submission_field "$id" status)"
  case "$status" in
    Accepted) ;;
    ""|"In Progress")
      fuze_die "the notarization of $(basename "$file") is not finished (status '${status:-unknown}'). Keep $directory unchanged and run this command again later with: --resume $id" ;;
    *)
      xcrun notarytool log "$id" "${auth[@]}" "$logs/$id.json" >/dev/null 2>&1 || true
      fuze_die "notarization of $(basename "$file") ended with status '$status' (submission $id, log: $logs/$id.json)" ;;
  esac
  xcrun notarytool log "$id" "${auth[@]}" "$logs/$id.json" >/dev/null 2>&1 || true
  fuze_log "Accepted: submission $id (log: $logs/$id.json)"
}

# The submission to take up, by the name of the file it holds.
resumed_app=""
resumed_dmg=""
dmg=""
if [[ -n "$resume" ]]; then
  resumed_name="$(submission_field "$resume" name)"
  case "$resumed_name" in
    "$app_name.zip") resumed_app="$resume" ;;
    "$app_name-"*.dmg)
      resumed_dmg="$resume"
      dmg="$directory/$resumed_name"
      [[ -f "$dmg" ]] || fuze_die "submission $resume is for $resumed_name, which is not in $directory" ;;
    *) fuze_die "submission $resume is unknown or not one of this script (file '$resumed_name')" ;;
  esac
fi

check_arguments+=(--notarized)
if [[ -n "$resumed_dmg" ]]; then
  # The application of this DMG is stapled already.
  bash "$FUZE_ROOT/tools/check-bundle.sh" "${check_arguments[@]}"
else
  # 1-2. Application. Stapling fails if the resumed submission was for
  # another build: the ticket names the signature it was made for.
  ditto -c -k --sequesterRsrc --keepParent "$app" "$work/$app_name.zip"
  notarize "$work/$app_name.zip" "$resumed_app"
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
  bash "$FUZE_ROOT/tools/check-bundle.sh" "${check_arguments[@]}"

  # 3. DMG around the stapled application, signed with the same identity.
  bash "$FUZE_ROOT/tools/build-macos.sh" --signed --package-only "$directory"
  for candidate in "$directory"/*.dmg; do
    [[ -e "$candidate" ]] || continue
    [[ -z "$dmg" ]] || fuze_die "more than one DMG in $directory"
    dmg="$candidate"
  done
  [[ -n "$dmg" ]] || fuze_die "no DMG was created in $directory"
  case "$dmg" in *-unsigned.dmg) fuze_die "the DMG was not signed" ;; esac
fi

# 4. DMG.
notarize "$dmg" "$resumed_dmg"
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
