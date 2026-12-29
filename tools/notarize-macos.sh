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
source "$FUZE_ROOT/tools/lib/signing.sh"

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
stage=""
cleanup() {
  rm -rf "$work"
  if [[ -n "$stage" ]]; then rm -rf "$stage"; fi
}
trap cleanup EXIT
mkdir -p "$logs"

check_arguments=("$app" --signed)
[[ -n "$team" ]] && check_arguments+=(--team "$team")
bash "$FUZE_ROOT/tools/check-bundle.sh" "${check_arguments[@]}"
# Fail before any submission, including a resumed one, if the release inputs
# changed or a previous unsigned package shares the directory.
/usr/bin/python3 -I "$FUZE_ROOT/tools/release-material.py" "$directory"
version="$(plutil -extract CFBundleShortVersionString raw -o - "$app/Contents/Info.plist")"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fuze_die "invalid application version: $version"
dmg="$directory/$app_name-$version-macos-universal.dmg"
check_image_directory "$dmg"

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

receipt() {
  /usr/bin/python3 -I "$FUZE_ROOT/tools/notary-receipt.py" "$app" "$@"
}

# notarize <file> [<submission id>]: submits the file, or takes up the given
# submission of the same file, waits, keeps the log, fails unless Accepted.
notarize() {
  local file="$1" id="${2:-}" result status fingerprint
  if [[ -z "$id" ]]; then
    fuze_log "Submitting $(basename "$file") for notarization"
    fingerprint="$(receipt "$file" measure)"
    result="$(xcrun notarytool submit "$file" "${auth[@]}" --output-format json)" || true
    id="$(json_field id <<<"$result")"
    [[ -n "$id" ]] || fuze_die "notarytool did not accept the submission: $result"
    receipt "$file" submit "$id" --expected "$fingerprint"
  else
    receipt "$file" check "$id" > /dev/null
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
  accepted_id="$id"
  accepted_state="$(receipt "$file" check "$id")"
  fuze_log "Accepted: submission $id (log: $logs/$id.json)"
}

# The submission to take up, by the name of the file it holds.
resumed_app=""
resumed_dmg=""
if [[ -n "$resume" ]]; then
  resumed_name="$(submission_field "$resume" name)"
  case "$resumed_name" in
    "$app_name.zip") resumed_app="$resume" ;;
    "${dmg##*/}")
      resumed_dmg="$resume"
      [[ -f "$dmg" ]] || fuze_die "submission $resume is for $resumed_name, which is not in $directory" ;;
    *) fuze_die "submission $resume is unknown or not one of this script (file '$resumed_name')" ;;
  esac
fi

check_arguments+=(--notarized)
if [[ -n "$resumed_dmg" ]]; then
  # The application of this DMG is stapled already.
  bash "$FUZE_ROOT/tools/check-bundle.sh" "${check_arguments[@]}"
else
  # 1-2. Only a new submission needs the ZIP. A resume checks the signed
  # bundle against the original and the validated, stapled copy.
  archive="$work/$app_name.zip"
  if [[ -z "$resumed_app" ]]; then
    ditto -c -k --sequesterRsrc --keepParent "$app" "$archive"
  fi
  notarize "$archive" "$resumed_app"
  if [[ "$accepted_state" != "stapled" ]] || ! xcrun stapler validate "$app"; then
    stage="$(mktemp -d "$directory/.stapling.XXXXXX")"
    staged_app="$stage/$app_name.app"
    ditto "$app" "$staged_app"
    receipt "$archive" check "$accepted_id" --staged "$staged_app" > /dev/null
    xcrun stapler staple "$staged_app"
    xcrun stapler validate "$staged_app"
    # Stash both digests before swapping directories in one filesystem operation.
    receipt "$archive" stage "$accepted_id" --staged "$staged_app"
  fi
  [[ "$(receipt "$archive" check "$accepted_id")" == "stapled" ]] \
    || fuze_die "unexpected stapled application"
  xcrun stapler validate "$app"
  bash "$FUZE_ROOT/tools/check-bundle.sh" "${check_arguments[@]}"

  # 3. DMG around the stapled application, signed with the same identity.
  bash "$FUZE_ROOT/tools/build-macos.sh" --signed --package-only "$directory"
  [[ -f "$dmg" ]] || fuze_die "no DMG was created in $directory"
  check_image_directory "$dmg"
fi

# 4. DMG.
notarize "$dmg" "$resumed_dmg"
if [[ "$accepted_state" != "stapled" ]]; then
  if [[ -z "$stage" ]]; then stage="$(mktemp -d "$directory/.stapling.XXXXXX")"; fi
  staged="$stage/${dmg##*/}"
  cp -p "$dmg" "$staged"
  receipt "$staged" check "$accepted_id" > /dev/null
  xcrun stapler staple "$staged"
  xcrun stapler validate "$staged"
  receipt "$dmg" stage "$accepted_id" --staged "$staged"
  mv -f "$staged" "$dmg"
fi
xcrun stapler validate "$dmg"

# 5. Gatekeeper, then the checksums of the final bytes.
assessment="$(spctl --assess --type open --context context:primary-signature --verbose=4 "$dmg" 2>&1)" \
  || fuze_die "Gatekeeper rejects $dmg: $assessment"
grep -q 'source=Notarized Developer ID' <<<"$assessment" \
  || fuze_die "Gatekeeper does not report a notarized Developer ID disk image: $assessment"
check_image_directory "$dmg"
[[ "$(receipt "$dmg" check "$accepted_id")" == "stapled" ]] \
  || fuze_die "unexpected final DMG"
(cd "$directory" && rm -f SHA256SUMS && shasum -a 256 -- "${dmg##*/}" > SHA256SUMS)
fuze_log "Notarized and stapled: $dmg"
cat "$directory/SHA256SUMS"
