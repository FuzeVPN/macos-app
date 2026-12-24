#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Runs the release scripts (tools/build-macos.sh, check-bundle.sh,
# sign-macos.sh and notarize-macos.sh) in a copy of the repository, with
# stand-ins for Apple's tools, Flutter and the native build
# (tools/tests/apple-tools.py). It checks what the scripts ask of these tools
# and when they stop. It needs neither macOS nor a certificate, and says
# nothing about what codesign, the notarization service or macOS accept:
# docs/porting-status.md lists what a Mac must show.
#
# Usage: bash tools/tests/release-scripts-test.sh

set -euo pipefail

repository="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/fuzevpn-release-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
root="$work/repository"
export FAKE_STATE="$work/state"
python=/usr/bin/python3
[[ -x "$python" ]] || python="$(command -v python3)"

failures=0
fail() { printf 'FAIL %s: %s\n' "$case_name" "$1" >&2; failures=$((failures + 1)); }
start() { case_name="$1"; rm -rf "$FAKE_STATE"; mkdir -p "$FAKE_STATE"; : > "$FAKE_STATE/log"; printf '%s\n' "$1"; }

# succeeds <command>: runs it and shows its output when it fails.
succeeds() {
  "$@" >"$work/output" 2>&1 && return 0
  fail "failed: $*"
  sed 's/^/    /' "$work/output" >&2
}

# stops_with <text> <command>: the command must fail and print the text.
stops_with() {
  local text="$1"
  shift
  if "$@" >"$work/output" 2>&1; then
    fail "did not stop: $*"
  elif ! grep -qF -- "$text" "$work/output"; then
    fail "stopped without '$text'"
    sed 's/^/    /' "$work/output" >&2
  fi
}

calls() { grep -cE -- "$1" "$FAKE_STATE/log" || true; }
expect_calls() { [[ "$(calls "$2")" == "$1" ]] || fail "$(calls "$2") calls of '$2', expected $1"; }

# --- The copy of the repository ---------------------------------------------

mkdir -p "$root" "$work/bin" "$FAKE_STATE"
for file in .gitattributes .gitignore LICENSE LICENSING.md THIRD_PARTY_NOTICES.md pubspec.yaml licenses tools \
    assets/fonts/Archivo-OFL.txt third_party/flags/NOTICE.md third_party/tray_manager/LICENSE \
    third_party/tray_manager/FUZEVPN-PATCHES.md third_party/openvpn3-core/LICENSE.md \
    third_party/openvpn3-core/LICENSES third_party/openvpn3-core/FUZEVPN-PINNED-VERSION.txt \
    macos/Runner/Release.entitlements macos/PacketTunnel/PacketTunnel.entitlements; do
  mkdir -p "$root/$(dirname "$file")"
  cp -R "$repository/$file" "$root/$file"
done
printf '#!/usr/bin/env bash\necho "native build" >> "$FAKE_STATE/log"\n' > "$root/tools/build-native.sh"
printf '#!/usr/bin/env bash\n' > "$root/tools/check-xcode.sh"
printf '' > "$root/tools/xcode/generate_project.py"
for script in "$root"/tools/*.sh "$root"/tools/lib/*.sh; do
  sed -e "s|/usr/bin/python3|$python|g" -e 's|/usr/libexec/PlistBuddy|PlistBuddy|g' "$script" > "$work/script"
  cp "$work/script" "$script"
done

for tool in codesign ditto hdiutil lipo otool PlistBuddy plutil security spctl xattr xcrun; do
  printf '#!/usr/bin/env bash\nexec "%s" -I "%s" %s "$@"\n' "$python" "$repository/tools/tests/apple-tools.py" "$tool" \
    > "$work/bin/$tool"
done
printf '#!/usr/bin/env bash\necho Darwin\n' > "$work/bin/uname"
chmod +x "$work/bin"/*
export PATH="$work/bin:$PATH"

commit_all() {
  git -C "$1" add -A
  git -C "$1" -c user.name=test -c user.email=test@localhost -c commit.gpgsign=false commit -q -m test
}

# The toolchain that tools/bootstrap-macos.sh prepares. Flutter hands out the
# test application instead of building it.
export FUZE_TOOLCHAIN="$work/toolchain"
flutter="$FUZE_TOOLCHAIN/flutter"
mkdir -p "$flutter/bin/cache"
cat > "$flutter/bin/flutter" <<'STUB'
#!/usr/bin/env bash
echo "flutter $*" >> "$FAKE_STATE/log"
[[ "$1" == "build" ]] || exit 0
mkdir -p build/macos/Build/Products/Release
rm -rf build/macos/Build/Products/Release/FuzeVPN.app
cp -R "$FAKE_BUILT" build/macos/Build/Products/Release/FuzeVPN.app
app=build/macos/Build/Products/Release/FuzeVPN.app
[[ "${FLUTTER_XCODE_FUZE_SIGNING:-}" == "unsigned" ]] || SIGN_BUILT_APPLICATION "$app"
STUB
sed "s|SIGN_BUILT_APPLICATION|\"$work/bin/sign-as-xcode\"|" "$flutter/bin/flutter" > "$work/script"
cp "$work/script" "$flutter/bin/flutter"
chmod +x "$flutter/bin/flutter"
git -C "$flutter" init -q
commit_all "$flutter"
commit="$(git -C "$flutter" rev-parse HEAD)"
"$python" -I - "$root/tools/dependency-pins.json" "$commit" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    pins = json.load(stream)
pins["flutter"]["commit"] = sys.argv[2]
with open(sys.argv[1], "w", encoding="utf-8") as stream:
    json.dump(pins, stream)
PY
pin() { "$python" -I -c 'import json, sys
value = json.load(open(sys.argv[1]))
for key in sys.argv[2].split("."): value = value[key]
print(value)' "$root/tools/dependency-pins.json" "$1"; }
pin flutter.engine > "$flutter/bin/cache/engine-dart-sdk.stamp"
mkdir -p "$FUZE_TOOLCHAIN/go$(pin go.version)/bin"
printf '#!/usr/bin/env bash\n' > "$FUZE_TOOLCHAIN/go$(pin go.version)/bin/go"
chmod +x "$FUZE_TOOLCHAIN/go$(pin go.version)/bin/go"

# Notices of the native engines, which the build leaves in build/.
mkdir -p "$root/build/notices/fuzeengine" "$root/build/macos-native/notices"
printf 'notices\n' > "$root/build/notices/fuzeengine/fuzeengine-NOTICES.txt"
printf 'licence\n' > "$root/build/notices/fuzeengine/GPL-3.0.txt"
for port in openssl asio lz4 fmt xxhash; do
  printf 'licence\n' > "$root/build/macos-native/notices/$port-copyright.txt"
done
version="$(sed -n 's/^version: *\([^+]*\)+.*$/\1/p' "$root/pubspec.yaml")"
git -C "$root" init -q
commit_all "$root"

# --- The application --------------------------------------------------------

team=ABCDE12345
certificate="$("$python" -I -c 'import hashlib; print(hashlib.sha1(b"certificate in use").hexdigest().upper())')"
renewed="$(printf '%040d' 1)"
extension=Contents/Library/SystemExtensions/com.fuzevpn.mac.tunnel.systemextension

# write_plist <file> <Python expression>
write_plist() {
  "$python" -I -c 'import datetime, plistlib, sys
with open(sys.argv[1], "wb") as stream:
    plistlib.dump(eval(sys.argv[2]), stream)' "$1" "$2"
}

# make_application <directory> [<deployment target of the Intel slice>]:
# FuzeVPN.app as an unsigned build leaves it.
make_application() {
  local app="$1/FuzeVPN.app" intel="${2:-13.0}"
  rm -rf "$app"
  mkdir -p "$app/Contents/MacOS" "$app/Contents/Frameworks/App.framework" "$app/$extension/Contents/MacOS"
  printf 'code\n' > "$app/Contents/Frameworks/App.framework/App"
  printf 'arm64 13.0\nx86_64 %s\n' "$intel" > "$app/Contents/MacOS/FuzeVPN"
  printf 'arm64 13.0\nx86_64 %s\n' "$intel" > "$app/$extension/Contents/MacOS/com.fuzevpn.mac.tunnel"
  write_plist "$app/Contents/Info.plist" "{'CFBundleIdentifier': 'com.fuzevpn.mac', 'CFBundleExecutable': 'FuzeVPN',
    'CFBundleShortVersionString': '$version', 'CFBundleVersion': '1', 'LSMinimumSystemVersion': '13.0'}"
  write_plist "$app/$extension/Contents/Info.plist" "{'CFBundleIdentifier': 'com.fuzevpn.mac.tunnel',
    'CFBundleExecutable': 'com.fuzevpn.mac.tunnel', 'CFBundleShortVersionString': '$version', 'CFBundleVersion': '1',
    'FuzeOpenVpnEnabled': 'YES', 'NetworkExtension': {'NEMachServiceName': '.com.fuzevpn.mac.tunnel', 'NEProviderClasses': {
      'com.apple.networkextension.packet-tunnel': 'FuzeTunnel.PacketTunnelProvider'}}}"
}

# What Xcode leaves in a signed build: the team in the Mach service, embedded
# profiles and entitlements of both bundles.
cat > "$work/bin/sign-as-xcode" <<STUB
#!/usr/bin/env bash
set -euo pipefail
PlistBuddy -c 'Set :NetworkExtension:NEMachServiceName $team.com.fuzevpn.mac.tunnel' "\$1/$extension/Contents/Info.plist"
for bundle in "\$1/$extension" "\$1"; do
  printf 'profile\n' > "\$bundle/Contents/embedded.provisionprofile"
  codesign --force --sign $certificate --entitlements "$work/xcode.entitlements" "\$bundle"
done
STUB
chmod +x "$work/bin/sign-as-xcode"
write_plist "$work/xcode.entitlements" "{'com.apple.application-identifier': '$team.com.fuzevpn.mac',
  'com.apple.security.application-groups': ['$team.com.fuzevpn.mac'], 'com.apple.security.get-task-allow': True,
  'com.apple.developer.system-extension.install': True,
  'com.apple.developer.networking.networkextension': ['packet-tunnel-provider-systemextension']}"

# make_profile <file> <bundle identifier> [<Python expression of changes>]
make_profile() {
  write_plist "$1" "(lambda profile: (eval(\"\"\"${3:-None}\"\"\", {'profile': profile, 'datetime': datetime}), profile)[1])({
    'TeamIdentifier': ['$team'], 'ExpirationDate': datetime.datetime(2100, 1, 1),
    'DeveloperCertificates': [b'certificate it renews', b'certificate in use'],
    'Entitlements': {'com.apple.application-identifier': '$team.$2', 'com.apple.developer.team-identifier': '$team',
      'keychain-access-groups': ['$team.*'], 'com.apple.developer.system-extension.install': True,
      'com.apple.developer.networking.networkextension': ['packet-tunnel-provider-systemextension', 'dns-proxy-systemextension']}})"
}

export FAKE_BUILT="$work/built/FuzeVPN.app"
mkdir -p "$work/built"
make_application "$work/built"
signing_file="$root/macos/Configs/Signing.local.xcconfig"
mkdir -p "$(dirname "$signing_file")"
configure_signing() { printf 'FUZE_SIGNING = signed\nDEVELOPMENT_TEAM = %s\n' "$team" > "$signing_file"; }
configure_signing
output="$root/dist/macos/$version"
build() { bash "$root/tools/build-macos.sh" "$@"; }

# --- tools/check-bundle.sh --------------------------------------------------

start "The bundle check reads the deployment target of every slice"
make_application "$work"
succeeds bash "$root/tools/check-bundle.sh" "$work/FuzeVPN.app"
make_application "$work" 14.0
stops_with "the x86_64 slice of" bash "$root/tools/check-bundle.sh" "$work/FuzeVPN.app"

# --- tools/build-macos.sh ---------------------------------------------------

start "A signed build signs everything with the certificate Xcode used, and packs the committed OpenVPN source"
printf 'secret\n' > "$root/third_party/openvpn3-core/client.ovpn"
mkdir -p "$root/third_party/openvpn3-core/vcpkg_installed"
printf 'library\n' > "$root/third_party/openvpn3-core/vcpkg_installed/library.a"
succeeds build --signed
expect_calls 1 '^native build$'
expect_calls 0 'codesign .*--sign Developer ID'
# App.framework, the extension, the application and the DMG.
expect_calls 4 "codesign --force --sign $certificate --timestamp"
[[ -f "$output/FuzeVPN-$version-macos-universal.dmg" ]] || fail "no signed DMG"
source_zip="$FAKE_STATE/dmg/Licenses/OpenVPN3-corresponding-source.zip"
if [[ -f "$source_zip" ]]; then
  "$python" -I -c 'import sys, zipfile
print("\n".join(zipfile.ZipFile(sys.argv[1]).namelist()))' "$source_zip" > "$work/source"
  grep -q '^openvpn3-core/LICENSE.md' "$work/source" || fail "the source archive lacks the source"
  if grep -E 'client.ovpn|vcpkg_installed' "$work/source"; then fail "the source archive holds ignored files"; fi
else
  fail "no OpenVPN source in the DMG"
fi

start "An existing output directory stops the build before it starts"
stops_with "already exists" build --signed
expect_calls 0 '^native build$'
rm -rf "$output"

start "A signed build refuses OpenVPN source that is not committed"
printf 'change\n' >> "$root/third_party/openvpn3-core/LICENSE.md"
stops_with "commit or remove the changes" build --signed
expect_calls 0 '^native build$'
succeeds build --unsigned
grep -q 'warning: missing third-party notice: the OpenVPN 3 Core source' "$work/output" \
  || fail "the unsigned build does not say that the source is missing"
git -C "$root" checkout -q -- third_party
rm -rf "$output"

start "A signed build always includes OpenVPN"
printf 'FUZE_OPENVPN = NO // development\n' >> "$signing_file"
stops_with "signed builds include OpenVPN" build --signed
expect_calls 0 '^native build$'
printf 'FUZE_OPENVPN = YES\n' >> "$signing_file"
succeeds build --signed --no-dmg
configure_signing
rm -rf "$output"

# --- tools/sign-macos.sh ----------------------------------------------------

unsigned="$work/unsigned"
mkdir -p "$unsigned" "$work/profiles"
sign() {
  bash "$root/tools/sign-macos.sh" "$unsigned" --team "$team" \
    --app-profile "$work/profiles/PROFILE_APP" --tunnel-profile "$work/profiles/PROFILE_TUNNEL" "$@"
}
prepare() {
  start "$1"
  make_application "$unsigned"
  make_profile "$work/profiles/PROFILE_APP" com.fuzevpn.mac
  make_profile "$work/profiles/PROFILE_TUNNEL" com.fuzevpn.mac.tunnel
  # security also lists the expired certificate that this one renews.
  cat > "$FAKE_STATE/identities" <<IDENTITIES
Policy: Code Signing
  Matching identities
  1) $renewed "Developer ID Application: FuzeVPN Test ($team)" (CSSMERR_TP_CERT_EXPIRED)
  2) $certificate "Developer ID Application: FuzeVPN Test ($team)"
     2 identities found

  Valid identities only
  1) $certificate "Developer ID Application: FuzeVPN Test ($team)"
     1 valid identities found
IDENTITIES
}

prepare "An unsigned build is signed from its profiles and the entitlements of the repository"
succeeds sign
app="$unsigned/FuzeVPN.app"
cmp -s "$work/profiles/PROFILE_APP" "$app/Contents/embedded.provisionprofile" || fail "no application profile"
cmp -s "$work/profiles/PROFILE_TUNNEL" "$app/$extension/Contents/embedded.provisionprofile" || fail "no extension profile"
[[ "$(PlistBuddy -c 'Print :NetworkExtension:NEMachServiceName' "$app/$extension/Contents/Info.plist")" \
  == "$team.com.fuzevpn.mac.tunnel" ]] || fail "the Mach service does not name the team"
expect_calls 3 "codesign --force --sign $certificate --timestamp --options runtime"
codesign --display --entitlements - --xml "$app" > "$work/entitlements"
grep -qF "<string>$team.com.fuzevpn.mac</string>" "$work/entitlements" || fail "the entitlements do not name the team"
grep -qF 'com.apple.application-identifier' "$work/entitlements" || fail "no application identifier"
if grep -qF '$(' "$work/entitlements"; then fail "build settings are left in the entitlements"; fi

# refuses <title> <text> <profile> <bundle identifier> <change>
refuses() {
  prepare "$1"
  make_profile "$work/profiles/$3" "$4" "$5"
  stops_with "$2" sign
  grep -qF "the provisioning profile $3 cannot be used" "$work/output" || fail "the message does not name $3"
  expect_calls 0 'codesign --force'
}
refuses "An expired profile is refused before signing" "it expired on 2020" PROFILE_TUNNEL com.fuzevpn.mac.tunnel \
  "profile.update(ExpirationDate=datetime.datetime(2020, 1, 1))"
refuses "Exchanged profiles are refused before signing" "not for com.fuzevpn.mac" PROFILE_APP com.fuzevpn.mac.tunnel ""
refuses "A profile without the certificate is refused before signing" "does not hold the signing certificate" \
  PROFILE_APP com.fuzevpn.mac "profile.update(DeveloperCertificates=[b'certificate it renews'])"
refuses "A development profile is refused before signing" "is a development profile" \
  PROFILE_APP com.fuzevpn.mac "profile.update(ProvisionedDevices=['this Mac'])"
refuses "A profile without a capability is refused before signing" \
  "does not grant com.apple.developer.networking.networkextension" PROFILE_TUNNEL com.fuzevpn.mac.tunnel \
  "profile['Entitlements'].pop('com.apple.developer.networking.networkextension')"

prepare "A secret that is not a profile is refused before signing"
printf 'not a profile\n' > "$work/profiles/PROFILE_TUNNEL"
stops_with "PROFILE_TUNNEL is not a provisioning profile" sign
expect_calls 0 'codesign --force'

prepare "Two valid certificates need a choice"
printf '  2) %s "Developer ID Application: FuzeVPN Test (%s)"\n' "$renewed" "$team" >> "$FAKE_STATE/identities"
sed 's/ (CSSMERR_TP_CERT_EXPIRED)//' "$FAKE_STATE/identities" > "$work/script"
cp "$work/script" "$FAKE_STATE/identities"
stops_with "choose one with --identity" sign
succeeds sign --identity "$certificate"

prepare "A build without OpenVPN is refused once signed, and never notarized"
PlistBuddy -c 'Set :FuzeOpenVpnEnabled NO' "$unsigned/FuzeVPN.app/$extension/Contents/Info.plist"
succeeds bash "$root/tools/check-bundle.sh" "$unsigned/FuzeVPN.app"
stops_with "signed builds include OpenVPN" sign
stops_with "signed builds include OpenVPN" bash "$root/tools/notarize-macos.sh" "$unsigned" --keychain-profile test
expect_calls 0 '^xcrun notarytool submit '

# --- tools/notarize-macos.sh ------------------------------------------------

notarize() { bash "$root/tools/notarize-macos.sh" "$unsigned" --keychain-profile test "$@"; }
dmg="$unsigned/FuzeVPN-$version-macos-universal.dmg"
submissions() { expect_calls "$1" '^xcrun notarytool submit '; }

prepare "The application and the DMG are submitted once each"
rm -f "$dmg"
succeeds sign
succeeds notarize
submissions 2
[[ -f "$unsigned/SHA256SUMS" ]] || fail "no checksums"

prepare "A slow notarization is taken up again without a second submission"
rm -f "$dmg"
succeeds sign
printf 'In Progress\n' > "$FAKE_STATE/notarization-status"
stops_with "--resume submission-1" notarize
submissions 1
stops_with "--resume submission-1" notarize --resume submission-1
submissions 1
printf 'Accepted\n' > "$FAKE_STATE/notarization-status"
succeeds notarize --resume submission-1
submissions 2
# The DMG was submitted by this run: a later run takes it up as it is.
: > "$FAKE_STATE/log"
succeeds notarize --resume submission-2
submissions 0
expect_calls 0 '^hdiutil create'
expect_calls 0 'codesign --force'
stops_with "is unknown" notarize --resume submission-9

prepare "A rejected notarization stops"
rm -f "$dmg"
succeeds sign
printf 'Invalid\n' > "$FAKE_STATE/notarization-status"
stops_with "ended with status 'Invalid'" notarize
[[ ! -f "$dmg" ]] || fail "a DMG was made around a rejected application"

if [[ "$failures" != "0" ]]; then
  printf '%s failures\n' "$failures" >&2
  exit 1
fi
printf 'The release scripts passed.\n'
