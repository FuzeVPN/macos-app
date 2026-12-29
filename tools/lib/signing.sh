# SPDX-License-Identifier: MPL-2.0
# Developer ID signatures, for tools/build-macos.sh (which signs again what
# Xcode signed) and tools/sign-macos.sh (which signs an unsigned build).
# Source this file after common.sh; do not run it.

# The system extension of <FuzeVPN.app>.
tunnel_extension_of() {
  printf '%s\n' "$1/Contents/Library/SystemExtensions/$(fuze_pin macos.tunnel_bundle_identifier).systemextension"
}

# The release directory holds exactly one expected disk image. Never erase
# another one (for instance the earlier unsigned package) on the user's behalf.
check_image_directory() {
  local expected="$1" candidate
  for candidate in "${expected%/*}"/*.dmg; do
    [[ -e "$candidate" || -L "$candidate" ]] || continue
    [[ "$candidate" == "$expected" && -f "$candidate" && ! -L "$candidate" ]] \
      || fuze_die "unexpected DMG: $candidate. Move it out of the release directory first"
  done
}

# Name of the Developer ID Application certificate that signed <code>, empty
# when there is none.
signing_identity_of() {
  codesign --display --verbose=2 "$1" 2>&1 | sed -n 's/^Authority=\(Developer ID Application: .*\)$/\1/p' | head -n 1
}

# SHA-1 of the certificate that signed <code>. codesign --sign takes it as an
# identity. The name does not name one certificate: a renewed certificate
# keeps it, and codesign refuses an ambiguous name.
signing_certificate_of() {
  local work fingerprint=""
  work="$(mktemp -d "${TMPDIR:-/tmp}/fuzevpn-certificate.XXXXXX")"
  codesign --display "--extract-certificates=$work/certificate" "$1" >/dev/null 2>&1 || true
  if [[ -f "$work/certificate0" ]]; then
    fingerprint="$(shasum -a 1 "$work/certificate0" | awk '{print toupper($1)}')"
  fi
  rm -rf "$work"
  [[ "$fingerprint" =~ ^[0-9A-F]{40}$ ]] || fuze_die "could not read the certificate that signed $1"
  printf '%s\n' "$fingerprint"
}

# sign_code <identity> <codesign options and path>: signs with a secure
# timestamp, from the keychain FUZE_SIGNING_KEYCHAIN when it is set.
sign_code() {
  local identity="$1" keychain=()
  shift
  [[ -n "${FUZE_SIGNING_KEYCHAIN:-}" ]] && keychain=(--keychain "$FUZE_SIGNING_KEYCHAIN")
  codesign --force --sign "$identity" --timestamp "${keychain[@]+"${keychain[@]}"}" "$@"
}

# sign_application <FuzeVPN.app> <identity> <application entitlements>
# <extension entitlements>: signs from the inside out, with the hardened
# runtime: every framework and dynamic library under Contents/Frameworks, the
# system extension, then the application.
sign_application() {
  local app="$1" identity="$2" app_entitlements="$3" extension_entitlements="$4" nested
  if [[ -d "$app/Contents/Frameworks" ]]; then
    # -depth lists nested code before the bundle that contains it.
    while IFS= read -r -d '' nested; do
      sign_code "$identity" --options runtime "$nested"
    done < <(find "$app/Contents/Frameworks" -depth \( -name '*.framework' -o -name '*.dylib' \) -print0)
  fi
  sign_code "$identity" --options runtime --entitlements "$extension_entitlements" "$(tunnel_extension_of "$app")"
  sign_code "$identity" --options runtime --entitlements "$app_entitlements" "$app"
  codesign --verify --deep --strict --verbose=2 "$app" || fuze_die "the signature of $app is invalid after signing"
}
