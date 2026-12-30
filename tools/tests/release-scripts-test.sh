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
unset FUZE_VCPKG_TOOL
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
    third_party/openvpn3-core/client/ovpncli.cpp \
    macos/engine/xray-macos.patch macos/Runner/Release.entitlements macos/PacketTunnel/PacketTunnel.entitlements; do
  mkdir -p "$root/$(dirname "$file")"
  cp -R "$repository/$file" "$root/$file"
done
printf '#!/usr/bin/env bash\necho "native build" >> "$FAKE_STATE/log"\n' > "$root/tools/build-engine.sh"
printf '#!/usr/bin/env bash\necho "openvpn build" >> "$FAKE_STATE/log"\n' > "$root/tools/build-openvpn-deps.sh"
printf '#!/usr/bin/env bash\n' > "$root/tools/check-xcode.sh"
printf '' > "$root/tools/xcode/generate_project.py"
for script in "$root"/tools/*.sh "$root"/tools/lib/*.sh; do
  sed -e "s|/usr/bin/python3|$python|g" -e 's|/usr/libexec/PlistBuddy|PlistBuddy|g' "$script" > "$work/script"
  cp "$work/script" "$script"
done

for tool in codesign ditto hdiutil lipo otool PlistBuddy plutil security spctl xattr xcrun; do
  printf '#!/usr/bin/env bash\nexec "%s" -I "%s" %s "$@"\n' "$python" "$root/tools/tests/apple-tools.py" "$tool" \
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
[[ "$1" != "--no-version-check" ]] || shift
[[ "$1" == "build" ]] || exit 0
# Model how Flutter's argument parser consumes values and stops at --.
# Only a definition parsed as an option reaches the compiler.
dart_version=
while [[ $# -gt 0 ]]; do
  definition=
  case "$1" in
    --) break ;;
    --dart-define|--DartDefines|-D|--target|-t|--dart-define-from-file)
      [[ $# -ge 2 ]] || { echo "missing Flutter value for $1" >&2; exit 64; }
      case "$1" in --dart-define|--DartDefines|-D) definition="$2" ;; esac
      shift ;;
    --dart-define=*|--DartDefines=*) definition="${1#*=}" ;;
    -D*) definition="${1#-D}" ;;
  esac
  case "$definition" in FUZEVPN_VERSION=*) dart_version="${definition#*=}" ;; esac
  shift
done
printf '%s\n' "$dart_version" > "$FAKE_STATE/dart-version"
[[ ! -e "$FAKE_STATE/no-output" ]] || exit 0
snapshot="$FLUTTER_XCODE_FUZE_XCODE_NATIVE_DIR"
mkdir -p "$snapshot/lib" "$snapshot/notices"
cp -R build/notices/fuzeengine "$snapshot/notices"
cp build/macos-native/notices/* "$snapshot/notices"
make_stamp() {
  local file="$1" notice
  shift
  printf 'archs=x86_64 arm64\n' > "$file"
  for notice in "$@"; do
    printf 'sha256.%s=%s\n' "${notice##*/}" "$(shasum -a 256 "$notice" | awk '{print $1}')" >> "$file"
  done
}
make_stamp "$snapshot/lib/.fuzeengine.stamp" "$snapshot/notices/fuzeengine/"*
make_stamp "$snapshot/lib/.openvpn-deps.stamp" "$snapshot/notices/"*-copyright.txt
if [[ ! -f "$FAKE_STATE/missing-tool" ]]; then
  printf 'vcpkg_tool=%s\n' "$FLUTTER_XCODE_FUZE_VCPKG_TOOL" >> "$snapshot/lib/.openvpn-deps.stamp"
fi
if [[ -f "$FAKE_STATE/changed-notice" ]]; then
  printf 'changed after stamp\n' > "$snapshot/notices/openssl-copyright.txt"
fi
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
cp "$root/licenses/GPL-3.0.txt" "$root/build/notices/fuzeengine/GPL-3.0.txt"
cp "$root/macos/engine/xray-macos.patch" "$root/build/notices/fuzeengine/Xray-core-FuzeVPN.patch"
for port in openssl asio lz4 fmt xxhash; do
  printf 'licence\n' > "$root/build/macos-native/notices/$port-copyright.txt"
done
version="$(sed -n 's/^version: *\([^+]*\)+.*$/\1/p' "$root/pubspec.yaml")"
build_number="$(sed -n 's/^version: *[^+]*+\([0-9][0-9]*\)$/\1/p' "$root/pubspec.yaml")"
# An export-subst rule would expand this marker even in a clean checkout.
printf '$Format:%%H$\n' > "$root/third_party/openvpn3-core/export sample.txt"
git -C "$root" init -q
GIT_COMMITTER_DATE="2025-01-02T03:04:06Z" commit_all "$root"
build_revision="$(git -C "$root" rev-parse HEAD)"

# --- The application --------------------------------------------------------

team=ABCDE12345
certificate="$("$python" -I -c 'import hashlib; print(hashlib.sha1(b"certificate in use").hexdigest().upper())')"
renewed="$(printf '%040d' 1)"
extension=Contents/Library/SystemExtensions/com.fuzevpn.app.tunnel.systemextension

# write_plist <file> <Python expression>
write_plist() {
  "$python" -I -c 'import datetime, plistlib, sys
with open(sys.argv[1], "wb") as stream:
    plistlib.dump(eval(sys.argv[2]), stream)' "$1" "$2"
}

make_binary() {
  printf '\312\376\272\276arm64 13.0\nx86_64 %s\n' "${2:-13.0}" > "$1"
}

# make_application <directory> [<deployment target of the Intel slice>]:
# FuzeVPN.app as an unsigned build leaves it.
make_application() {
  local app="$1/FuzeVPN.app" intel="${2:-13.0}"
  rm -rf "$app"
  local frameworks="$app/Contents/Frameworks"
  mkdir -p "$app/Contents/MacOS" "$app/$extension/Contents/MacOS" \
    "$frameworks/App.framework/Resources/flutter_assets" "$frameworks/FlutterMacOS.framework/Versions/A"
  printf 'Flutter notices\n' | gzip -c > "$frameworks/App.framework/Resources/flutter_assets/NOTICES.Z"
  make_binary "$frameworks/App.framework/App" 11.0
  make_binary "$frameworks/FlutterMacOS.framework/Versions/A/FlutterMacOS" '10.15 legacy'
  ln -s A "$frameworks/FlutterMacOS.framework/Versions/Current"
  ln -s Versions/Current/FlutterMacOS "$frameworks/FlutterMacOS.framework/FlutterMacOS"
  make_binary "$app/Contents/MacOS/FuzeVPN" "$intel"
  make_binary "$app/$extension/Contents/MacOS/com.fuzevpn.app.tunnel" "$intel"
  chmod 755 "$app/Contents/MacOS/FuzeVPN" "$app/$extension/Contents/MacOS/com.fuzevpn.app.tunnel"
  write_plist "$app/Contents/Info.plist" "{'CFBundleIdentifier': 'com.fuzevpn.app', 'CFBundleExecutable': 'FuzeVPN',
    'CFBundleShortVersionString': '$version', 'CFBundleVersion': '$build_number', 'LSMinimumSystemVersion': '13.0',
    'FuzeBuildRevision': '$build_revision'}"
  write_plist "$app/$extension/Contents/Info.plist" "{'CFBundleIdentifier': 'com.fuzevpn.app.tunnel',
    'CFBundleExecutable': 'com.fuzevpn.app.tunnel', 'CFBundleShortVersionString': '$version', 'CFBundleVersion': '$build_number',
    'FuzeOpenVpnEnabled': 'YES', 'NetworkExtension': {'NEMachServiceName': '.com.fuzevpn.app.tunnel', 'NEProviderClasses': {
      'com.apple.networkextension.packet-tunnel': 'FuzeTunnel.PacketTunnelProvider'}}}"
}

# What Xcode leaves in a signed build: the team in the Mach service, embedded
# profiles and entitlements of both bundles.
cat > "$work/bin/sign-as-xcode" <<STUB
#!/usr/bin/env bash
set -euo pipefail
PlistBuddy -c 'Set :NetworkExtension:NEMachServiceName $team.com.fuzevpn.app.tunnel' "\$1/$extension/Contents/Info.plist"
for bundle in "\$1/$extension" "\$1"; do
  identifier="\$(plutil -extract CFBundleIdentifier raw -o - "\$bundle/Contents/Info.plist")"
  cp "$work/\$identifier.profile" "\$bundle/Contents/embedded.provisionprofile"
  codesign --force --sign $certificate --entitlements "$work/\$identifier.entitlements" "\$bundle"
done
STUB
chmod +x "$work/bin/sign-as-xcode"

# make_profile <file> <bundle identifier> [<Python expression of changes>]
make_profile() {
  write_plist "$1" "(lambda profile: (eval(\"\"\"${3:-None}\"\"\", {'profile': profile, 'datetime': datetime}), profile)[1])({
    'TeamIdentifier': ['$team'], 'ExpirationDate': datetime.datetime(2100, 1, 1),
    'DeveloperCertificates': [b'certificate it renews', b'certificate in use'],
    'Entitlements': {'com.apple.application-identifier': '$team.$2', 'com.apple.developer.team-identifier': '$team',
      'keychain-access-groups': ['$team.*'], 'com.apple.developer.system-extension.install': True,
      'com.apple.developer.networking.networkextension': ['packet-tunnel-provider-systemextension', 'dns-proxy-systemextension']}})"
}

for identifier in com.fuzevpn.app com.fuzevpn.app.tunnel; do
  make_profile "$work/$identifier.profile" "$identifier"
  write_plist "$work/$identifier.entitlements" "{'com.apple.application-identifier': '$team.$identifier',
    'com.apple.developer.team-identifier': '$team',
    'com.apple.security.app-sandbox': True, 'com.apple.security.network.client': True,
    'com.apple.security.network.server': True, 'com.apple.security.get-task-allow': True,
    'com.apple.security.application-groups': ['$team.com.fuzevpn.app'],
    'com.apple.developer.networking.networkextension': ['packet-tunnel-provider-systemextension'],
    **({'keychain-access-groups': ['$team.com.fuzevpn.app'], 'com.apple.developer.system-extension.install': True}
       if '$identifier' == 'com.fuzevpn.app' else {})}"
done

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

check_bundle() { bash "$root/tools/check-bundle.sh" "$work/FuzeVPN.app" "$@"; }

start "The application and tunnel must both be executable after a transfer"
make_application "$work"
for program in "$work/FuzeVPN.app/Contents/MacOS/FuzeVPN" \
    "$work/FuzeVPN.app/$extension/Contents/MacOS/com.fuzevpn.app.tunnel"; do
  chmod 644 "$program"
  stops_with "missing execute permission on" check_bundle
  stops_with "missing execute permission on" check_bundle --signed
  chmod 755 "$program"
done
expect_calls 0 '^codesign '
expect_calls 0 '^lipo '
succeeds check_bundle

start "The bundle check reads the deployment target of every slice"
make_application "$work"
succeeds bash "$root/tools/check-bundle.sh" "$work/FuzeVPN.app"
expect_calls 1 '^otool -arch x86_64 -l .*/FlutterMacOS.framework/Versions/A/FlutterMacOS$'
make_application "$work" 14.0
stops_with "the x86_64 slice of" bash "$root/tools/check-bundle.sh" "$work/FuzeVPN.app"

start "Both Flutter frameworks are required and their executables must be real"
frameworks="$work/FuzeVPN.app/Contents/Frameworks"
make_application "$work"
rm -rf "$frameworks/FlutterMacOS.framework"
stops_with "missing executable $frameworks/FlutterMacOS.framework/FlutterMacOS" check_bundle
make_application "$work"
rm -rf "$frameworks/App.framework"
stops_with "missing executable $frameworks/App.framework/App" check_bundle
make_application "$work"
printf 'code\n' > "$frameworks/App.framework/App"
stops_with "not a Mach-O file" check_bundle

start "A plugin, nested library or helper can break one architecture of the application"
make_application "$work"
mkdir -p "$frameworks/Example.framework"
printf '\317\372\355\376arm64 13.0\n' > "$frameworks/Example.framework/Example"
stops_with "Example.framework/Example has architectures 'arm64'" check_bundle
make_binary "$frameworks/Example.framework/Example" 14.0
stops_with "Example.framework/Example has deployment target '14.0'" check_bundle
make_binary "$frameworks/Example.framework/Example" 13.0.0
embedded="$work/FuzeVPN.app/$extension/Contents/Frameworks"
mkdir -p "$embedded"
make_binary "$embedded/Example.dylib" 13.0.1
stops_with "Example.dylib has deployment target '13.0.1'" check_bundle
make_binary "$embedded/Example.dylib" 12.0
printf '\317\372\355\376arm64 13.0\n' > "$embedded/Helper Tool"
stops_with "Helper Tool has architectures 'arm64'" check_bundle
make_binary "$embedded/Helper Tool" '13.0 2'
stops_with "Helper Tool is not built for macOS" check_bundle
make_binary "$embedded/Helper Tool" '13.0 MACOS'
succeeds check_bundle

start "Strong local loads must resolve on every slice, including inherited runpaths"
make_application "$work"
cat > "$FAKE_STATE/FuzeVPN.x86_64.loads" <<'LOADS'
      cmd LC_LOAD_DYLIB
     name @executable_path/../Frameworks/foo.dylib (offset 24)
      cmd LC_RPATH
     path @executable_path/../Frameworks (offset 12)
      cmd LC_RPATH
     path /usr/lib/swift (offset 12)
      cmd LC_LOAD_DYLIB
     name @rpath/libswiftCore.dylib (offset 24)
      cmd LC_LOAD_DYLIB
     name /System/Library/Frameworks/Foundation.framework/Versions/C/Foundation (offset 24)
      cmd LC_LOAD_WEAK_DYLIB
     name @rpath/optional.dylib (offset 24)
LOADS
stops_with "FuzeVPN is missing required dependency @executable_path/../Frameworks/foo.dylib" check_bundle
make_binary "$frameworks/foo.dylib"
cat > "$FAKE_STATE/foo.dylib.x86_64.loads" <<'LOADS'
      cmd LC_REEXPORT_DYLIB
     name @rpath/Support Library.dylib (offset 24)
      cmd LC_LOAD_DYLIB
     name @loader_path/Private/bar.dylib (offset 24)
LOADS
stops_with "foo.dylib is missing required dependency @rpath/Support Library.dylib" check_bundle
make_binary "$frameworks/Support Library.dylib"
stops_with "foo.dylib is missing required dependency @loader_path/Private/bar.dylib" check_bundle
mkdir -p "$frameworks/Private"
make_binary "$frameworks/Private/bar.dylib"
succeeds check_bundle

# --- tools/build-macos.sh ---------------------------------------------------

start "A signed build signs everything with the certificate Xcode used, and packs the committed OpenVPN source"
printf 'secret\n' > "$root/third_party/openvpn3-core/client.ovpn"
mkdir -p "$root/third_party/openvpn3-core/vcpkg_installed"
printf 'library\n' > "$root/third_party/openvpn3-core/vcpkg_installed/library.a"
succeeds build --signed
expect_calls 1 '^native build$'
expect_calls 0 'codesign .*--sign Developer ID'
# App.framework, FlutterMacOS.framework, the extension, the application and the DMG.
expect_calls 5 "codesign --force --sign $certificate --timestamp"
[[ -f "$output/FuzeVPN-$version-macos-universal.dmg" ]] || fail "no signed DMG"
source_zip="$FAKE_STATE/dmg/Licenses/OpenVPN3-corresponding-source.zip"
if [[ -f "$source_zip" ]]; then
  "$python" -I - "$source_zip" "$root" "$build_revision" > "$work/source" <<'PY'
import subprocess, sys, zipfile
archive, root, revision = sys.argv[1:]
def git(*args):
    return subprocess.check_output(["git", "-C", root, *args])
with zipfile.ZipFile(archive) as source:
    assert source.comment == revision.encode("ascii")
    assert all(item.date_time == (2025, 1, 2, 3, 4, 6) for item in source.infolist())
    tree = revision + ":third_party/openvpn3-core"
    expected = git("ls-tree", "-r", "--name-only", tree).decode().splitlines()
    assert sorted(name for name in source.namelist() if not name.endswith("/")) == sorted(
        "openvpn3-core/" + name for name in expected)
    assert source.read("openvpn3-core/LICENSE.md") == git("show", tree + "/LICENSE.md")
    print("\n".join(source.namelist()))
PY
  grep -q '^openvpn3-core/LICENSE.md' "$work/source" || fail "the source archive lacks the source"
  if grep -E '(^|/)(client\.ovpn$|vcpkg_installed(/|$))' "$work/source"; then fail "the source archive holds ignored files"; fi
else
  fail "no OpenVPN source in the DMG"
fi

start "An existing output directory stops the build before it starts"
stops_with "already exists" build --signed
expect_calls 0 '^native build$'
rm -rf "$output"

start "No-output Flutter invocations cannot publish an earlier product"
stops_with "cannot produce" build --signed -- --config-only
for option in --DartDefines --dart-define; do
  stops_with "set the application version" build --signed -- "$option=FUZEVPN_VERSION=9.9.9"
  stops_with "set the application version" build --signed -- "$option" FUZEVPN_VERSION=9.9.9
  stops_with "set the application version" build --signed -- "$option=FUZEVPN_VERSION"
done
for option in --extra-front-end-options --ExtraFrontEndOptions; do
  stops_with "set the application version" build --signed -- "$option=-DFUZEVPN_VERSION=9.9.9"
  stops_with "set the application version" build --signed -- "$option" '--verbosity=error,--define=FUZEVPN_VERSION=9.9.9'
  stops_with "set the application version" build --signed -- "$option=-D,FUZEVPN_VERSION=9.9.9"
  stops_with "set the application version" build --signed -- "$option=--define" "$option=FUZEVPN_VERSION=9.9.9"
done
stops_with "set the application version" build --signed -- -DFUZEVPN_VERSION=9.9.9
stops_with "set the application version" build --signed -- -D FUZEVPN_VERSION=9.9.9
expect_calls 0 '^flutter '
[[ -d "$root/build/macos/Build/Products/Release/FuzeVPN.app" ]] || fail "stale product fixture missing"
touch "$FAKE_STATE/no-output"
stops_with "did not produce" build --signed
expect_calls 0 '^hdiutil create'
[[ ! -e "$output" ]] || fail "a prior application was published"

start "Two builds cannot share the same Release product"
exec 7>>"$root/build/.macos-release.lock"
"$python" -I -c 'import fcntl; fcntl.flock(7, fcntl.LOCK_EX)'
stops_with "another macOS release build" build --signed
exec 7>&-
expect_calls 0 '^native build$'
expect_calls 0 '^flutter '

start "Flutter arguments cannot re-enable downloads in an offline build"
for override in --pub --version-check --pub=true --version-check=true; do
  stops_with "incompatible with --offline" build --unsigned --offline --no-dmg -- "$override"
done
expect_calls 0 '^native build$'
expect_calls 0 '^flutter '

start "Offline builds validate the SDK before disabling version checks in both commands"
stops_with "offline build requires" build --unsigned --offline --no-dmg
expect_calls 0 '^flutter '
"$python" -I -B "$root/tools/tests/flutter-fixture.py" "$flutter" "$root/tools/dependency-pins.json"
succeeds build --unsigned --offline --no-dmg -- --DartDefines=FUZEVPN_BROWSER_CLIENT_ID=fixture
expect_calls 1 '^flutter --no-version-check pub get --enforce-lockfile --offline$'
expect_calls 1 '^flutter --no-version-check build macos '
expect_calls 1 " --dart-define=FUZEVPN_VERSION=$version --DartDefines=FUZEVPN_BROWSER_CLIENT_ID=fixture$"
[[ "$(cat "$FAKE_STATE/dart-version")" == "$version" ]] || fail "missing default Dart version"
rm -rf "$output"

start "A Flutter separator or pending argument cannot consume the internal Dart version"
for option in --dart-define --DartDefines -D --target -t --dart-define-from-file; do
  stops_with "missing Flutter value for $option" build --unsigned --no-dmg --build-name 9.9.9 -- "$option"
done
[[ ! -e "$root/dist/macos/9.9.9" ]] || fail "an incomplete Flutter command published a build"
for bundle in "$FAKE_BUILT" "$FAKE_BUILT/$extension"; do
  PlistBuddy -c 'Set :CFBundleShortVersionString 9.9.9' "$bundle/Contents/Info.plist"
done
succeeds build --unsigned --no-dmg --build-name 9.9.9 -- -- lib/main.dart
expect_calls 1 ' --dart-define=FUZEVPN_VERSION=9\.9\.9 -- lib/main\.dart$'
[[ "$(cat "$FAKE_STATE/dart-version")" == 9.9.9 ]] || fail "the separator hid the requested Dart version"
rm -rf "$root/dist/macos/9.9.9"
make_application "$work/built"

start "The built version, build number and revision must match this invocation"
stops_with "unexpected CFBundleShortVersionString" build --signed --build-name 9.9.9
stops_with "unexpected CFBundleVersion" build --signed --build-number 987654
PlistBuddy -c 'Set :FuzeBuildRevision stale' "$FAKE_BUILT/Contents/Info.plist"
stops_with "unexpected FuzeBuildRevision" build --signed
make_application "$work/built"
expect_calls 0 '^hdiutil create'
[[ ! -e "$output" ]] || fail "a mismatched application was published"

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
succeeds build --unsigned -- --extra-front-end-options=--verbosity=error,-DFUZEVPN_VERSION_LABEL=fixture
expect_calls 1 ' --extra-front-end-options=--verbosity=error,-DFUZEVPN_VERSION_LABEL=fixture$'
expect_calls 1 '^native build$'
expect_calls 0 '^openvpn build$'
[[ ! -e "$output/Licenses/OpenVPN3-version.txt" ]] || fail "OpenVPN is disabled"
rm -rf "$output"
printf 'FUZE_OPENVPN = YES\n' >> "$signing_file"
succeeds build --signed --no-dmg
expect_calls 1 '^openvpn build$'
configure_signing
rm -rf "$output"

start "An incomplete dependency cache or unrelated patch cannot ship"
patch_file="$root/build/notices/fuzeengine/Xray-core-FuzeVPN.patch"
printf 'unrelated patch\n' > "$patch_file"
stops_with "Xray-core-FuzeVPN.patch differs" build --signed
rm -rf "$output"
cp "$root/macos/engine/xray-macos.patch" "$patch_file"
touch "$FAKE_STATE/changed-notice"
stops_with "openssl-copyright.txt differs from" build --signed
rm -f "$FAKE_STATE/changed-notice"
rm -rf "$output"
mv "$root/licenses/Flutter-BSD-3-Clause.txt" "$work/saved-license"
stops_with "Flutter-BSD-3-Clause.txt" build --signed
mv "$work/saved-license" "$root/licenses/Flutter-BSD-3-Clause.txt"
rm -rf "$output"
expect_calls 0 '^hdiutil create'

# --- tools/sign-macos.sh ----------------------------------------------------

start "A repository-local export rule cannot silently remove a compiled source"
mkdir -p "$root/.git/info"
printf '*.cpp export-ignore\n' > "$root/.git/info/attributes"
stops_with "missing committed source" build --signed --no-dmg
[[ ! -e "$output/release-material.json" ]] || fail "a partial archive entered the manifest"
rm -f "$root/.git/info/attributes"
rm -rf "$output"

start "Only unsigned development builds may use a prebuilt vcpkg tool"
FUZE_VCPKG_TOOL=prebuilt stops_with "build the vcpkg tool from source" build --signed --no-dmg
expect_calls 0 '^native build$'
touch "$FAKE_STATE/missing-tool"
stops_with "missing or invalid vcpkg tool mode" build --unsigned --no-dmg
rm -rf "$output"
rm "$FAKE_STATE/missing-tool"
printf '*.cpp export-ignore\n*.txt export-subst\n' > "$work/global-attributes"
TZ=UTC+9 GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=core.autocrlf GIT_CONFIG_VALUE_0=true \
  GIT_CONFIG_KEY_1=core.attributesFile GIT_CONFIG_VALUE_1="$work/global-attributes" \
  FUZE_VCPKG_TOOL=prebuilt succeeds build --unsigned --no-dmg
mv "$output" "$work/prebuilt"
grep -q '"vcpkg_tool": "prebuilt"' "$work/prebuilt/release-material.json" || fail "missing prebuilt mode"

unsigned="$work/unsigned"
start "The unsigned handoff freezes the material of the build"
TZ=UTC-8 succeeds build --unsigned --no-dmg
mv "$output" "$unsigned"
grep -q '"vcpkg_tool": "source"' "$unsigned/release-material.json" || fail "missing source mode"
cmp "$work/prebuilt/Licenses/OpenVPN3-corresponding-source.zip" "$unsigned/Licenses/OpenVPN3-corresponding-source.zip" \
  || fail "the same Git revision produced different source archives"
mkdir -p "$work/profiles"
check_material() { "$python" -I "$root/tools/release-material.py" "$unsigned"; }
succeeds check_material
while IFS= read -r -d '' item; do
  mv "$item" "$work/saved-material"
  stops_with "missing or empty" check_material
  : > "$item"
  stops_with "missing or empty" check_material
  mv "$work/saved-material" "$item"
done < <(find "$unsigned/Licenses" -type f -print0)
archive="$unsigned/Licenses/OpenVPN3-corresponding-source.zip"
mv "$archive" "$work/archive"
printf 'not a zip\n' > "$archive"
stops_with "release material" check_material

# A valid ZIP and the right commit ID do not prove that the entire source
# arrived. Check the specific failure before comparing the manifest digest.
export_with_attributes() {
  printf '%s\n' "$1" > "$work/global-attributes"
  git -C "$root/third_party/openvpn3-core" -c "core.attributesFile=$work/global-attributes" \
    archive --format=zip --prefix=openvpn3-core/ --output="$archive" "$build_revision"
}
export_with_attributes '*.cpp export-ignore'
stops_with "missing committed source" check_material
export_with_attributes '*.txt export-subst'
stops_with "source differs from the commit: openvpn3-core/export sample.txt" check_material
for extra in client/ovpncli.cpp extra.cpp; do
  cp "$work/archive" "$archive"
  "$python" -I -W ignore::UserWarning - "$archive" "$extra" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "a") as source:
    source.writestr("openvpn3-core/" + sys.argv[2], b"extra entry")
PY
  stops_with "unexpected or duplicate path" check_material
done
mv "$work/archive" "$archive"
notice="$unsigned/FuzeVPN.app/Contents/Frameworks/App.framework/Resources/flutter_assets/NOTICES.Z"
mv "$notice" "$work/compressed"
stops_with "NOTICES.Z" check_material
printf 'not a gzip\n' > "$notice"
stops_with "release material" check_material
mv "$work/compressed" "$notice"
binary="$unsigned/FuzeVPN.app/Contents/MacOS/FuzeVPN"
cp "$binary" "$work/binary"
printf 'another binary\n' > "$binary"
stops_with "differ from release-material.json" check_material
mv "$work/binary" "$binary"
printf 'replaced after build\n' > "$root/build/notices/fuzeengine/fuzeengine-NOTICES.txt"
succeeds check_material
grep -q '^notices$' "$unsigned/Licenses/fuzeengine/fuzeengine-NOTICES.txt" || fail "live cache affected output"
sign() {
  bash "$root/tools/sign-macos.sh" "$unsigned" --team "$team" \
    --app-profile "$work/profiles/PROFILE_APP" --tunnel-profile "$work/profiles/PROFILE_TUNNEL" "$@"
}
prepare() {
  start "$1"
  make_application "$unsigned"
  make_profile "$work/profiles/PROFILE_APP" com.fuzevpn.app
  make_profile "$work/profiles/PROFILE_TUNNEL" com.fuzevpn.app.tunnel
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

unsigned="$work/prebuilt"
prepare "Signing refuses a prebuilt vcpkg tool even after the build environment has gone"
stops_with "distribution requires a vcpkg tool built from source" sign
expect_calls 0 'codesign --force'
expect_calls 0 'security find-identity'

unsigned="$work/unsigned"
prepare "An unsigned build is signed from its profiles and the entitlements of the repository"
succeeds sign
app="$unsigned/FuzeVPN.app"
cmp -s "$work/profiles/PROFILE_APP" "$app/Contents/embedded.provisionprofile" || fail "no application profile"
cmp -s "$work/profiles/PROFILE_TUNNEL" "$app/$extension/Contents/embedded.provisionprofile" || fail "no extension profile"
[[ "$(PlistBuddy -c 'Print :NetworkExtension:NEMachServiceName' "$app/$extension/Contents/Info.plist")" \
  == "$team.com.fuzevpn.app.tunnel" ]] || fail "the Mach service does not name the team"
expect_calls 4 "codesign --force --sign $certificate --timestamp --options runtime"
codesign --display --entitlements - --xml "$app" > "$work/entitlements"
grep -qF "<string>$team.com.fuzevpn.app</string>" "$work/entitlements" || fail "the entitlements do not name the team"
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
refuses "An expired profile is refused before signing" "it expired on 2020" PROFILE_TUNNEL com.fuzevpn.app.tunnel \
  "profile.update(ExpirationDate=datetime.datetime(2020, 1, 1))"
refuses "Exchanged profiles are refused before signing" "not for com.fuzevpn.app" PROFILE_APP com.fuzevpn.app.tunnel ""
refuses "A profile without the certificate is refused before signing" "does not hold the signing certificate" \
  PROFILE_APP com.fuzevpn.app "profile.update(DeveloperCertificates=[b'certificate it renews'])"
refuses "A development profile is refused before signing" "is a development profile" \
  PROFILE_APP com.fuzevpn.app "profile.update(ProvisionedDevices=['this Mac'])"
refuses "A profile without a capability is refused before signing" \
  "does not grant com.apple.developer.networking.networkextension" PROFILE_TUNNEL com.fuzevpn.app.tunnel \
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

prepare "Notarization checks the actual entitlements of each signed target against its profile"
succeeds sign
app="$unsigned/FuzeVPN.app"
app_signature="$app/.signature"
tunnel_signature="$app/$extension/.signature"
cp "$app_signature" "$work/app.signature"
cp "$tunnel_signature" "$work/tunnel.signature"
PlistBuddy -c "Set :com.apple.application-identifier $team.com.fuzevpn.app.tunnel" "$app_signature"
PlistBuddy -c "Set :com.apple.application-identifier $team.com.fuzevpn.app" "$tunnel_signature"
stops_with "com.fuzevpn.app has an incorrect signed entitlement: com.apple.application-identifier" notarize
cp "$work/app.signature" "$app_signature"
stops_with "com.fuzevpn.app.tunnel has an incorrect signed entitlement: com.apple.application-identifier" notarize
cp "$work/tunnel.signature" "$tunnel_signature"

wrong_entitlement() {
  local signature="$1" key="$2" value="$3"
  cp "$signature" "$work/original.signature"
  "$python" -I -c 'import json, plistlib, sys
path, key, value = sys.argv[1:]
with open(path, "rb") as stream:
    rights = plistlib.load(stream)
rights[key] = json.loads(value)
with open(path, "wb") as stream:
    plistlib.dump(rights, stream)' "$signature" "$key" "$value"
  stops_with "${4:-incorrect} signed entitlement: $key" notarize
  cp "$work/original.signature" "$signature"
}
wrong_entitlement "$app_signature" com.apple.developer.system-extension.install false
wrong_entitlement "$app_signature" com.apple.developer.system-extension.install 1
wrong_entitlement "$app_signature" keychain-access-groups '["wrong"]'
wrong_entitlement "$tunnel_signature" com.apple.developer.team-identifier '"ABCDE54321"'
wrong_entitlement "$tunnel_signature" com.apple.security.application-groups "\"$team.com.fuzevpn.app\""
wrong_entitlement "$tunnel_signature" com.apple.developer.networking.networkextension '"packet-tunnel-provider-systemextension"'
wrong_entitlement "$tunnel_signature" com.apple.security.app-sandbox false
wrong_entitlement "$app_signature" com.apple.developer.applesignin '["Default"]' unexpected
wrong_entitlement "$tunnel_signature" com.apple.developer.applesignin '["Default"]' unexpected
printf 'ABCDE54321\n' > "$FAKE_STATE/extension-team"
stops_with "signed by team ABCDE54321, expected $team" notarize
rm "$FAKE_STATE/extension-team"
cp "$app/Contents/embedded.provisionprofile" "$app/$extension/Contents/embedded.provisionprofile"
stops_with "not for com.fuzevpn.app.tunnel" notarize
submissions 0

prepare "Audit - naming a DMG identity does not sign the unsigned application"
if FUZE_DMG_SIGN_IDENTITY="$certificate" build --signed --package-only "$unsigned" >"$work/audit" 2>&1; then
  fail "a signed DMG was packaged around an unsigned application"
fi
expect_calls 0 '^hdiutil create'
succeeds sign
FUZE_DMG_SIGN_IDENTITY="$certificate" succeeds build --signed --package-only "$unsigned"
expect_calls 1 '^hdiutil create'
rm -f "$dmg"

prepare "Audit - a leftover unsigned DMG must be handled before the first submission"
succeeds sign
printf 'unsigned fixture' > "$unsigned/FuzeVPN-$version-macos-universal-unsigned.dmg"
stops_with "unexpected DMG" notarize
submissions 0
expect_calls 0 '^hdiutil create'
rm -f "$unsigned/FuzeVPN-$version-macos-universal-unsigned.dmg"

prepare "The application and the DMG are submitted once each"
rm -f "$dmg"
succeeds sign
succeeds notarize
submissions 2
[[ -f "$unsigned/SHA256SUMS" ]] || fail "no checksums"
[[ "$(wc -l < "$unsigned/SHA256SUMS")" -eq 1 ]] || fail "unexpected checksum count"
(cd "$unsigned" && shasum -a 256 -c SHA256SUMS) || fail "checksum mismatch"

prepare "A slow notarization is taken up again without a second submission"
rm -f "$dmg"
succeeds sign
printf 'In Progress\n' > "$FAKE_STATE/notarization-status"
stops_with "--resume submission-1" notarize
submissions 1
stops_with "--resume submission-1" notarize --resume submission-1
submissions 1
printf 'Accepted\n' > "$FAKE_STATE/notarization-status"
printf 'revision B\n' >> "$root/third_party/openvpn3-core/LICENSE.md"
commit_all "$root"
stops_with "not the build revision" notarize --resume submission-1
submissions 1
expect_calls 0 '^hdiutil create'
git -C "$root" checkout -q --detach "$build_revision"
frozen="$unsigned/Licenses/fuzeengine/fuzeengine-NOTICES.txt"
cp "$frozen" "$work/frozen"
printf 'another build\n' > "$frozen"
stops_with "differ from release-material.json" notarize --resume submission-1
submissions 1
expect_calls 0 '^hdiutil create'
mv "$work/frozen" "$frozen"
succeeds notarize --resume submission-1
submissions 2
# The DMG was submitted by this run: a later run takes it up as it is.
: > "$FAKE_STATE/log"
succeeds notarize --resume submission-2
submissions 0
expect_calls 0 '^hdiutil create'
expect_calls 0 'codesign --force'
stops_with "is unknown" notarize --resume submission-9

prepare "An interruption after application stapling does not require another ZIP or replacement ticket"
rm -f "$dmg"
succeeds sign
printf 'true\n' > "$FAKE_STATE/stop-before-package"
stops_with "interrupted after application stapling" notarize
submissions 1
expect_calls 0 '^hdiutil create'
expect_calls 1 '^xcrun stapler staple .*\.app$'
ticket="$unsigned/FuzeVPN.app/Contents/CodeResources"
[[ "$(cat "$ticket")" == 'application ticket' ]] || fail "stapled bundle not installed"
rm "$FAKE_STATE/stop-before-package"
printf 'foreign data\n' > "$unsigned/FuzeVPN.app/Contents/foreign"
stops_with "release bytes differ" notarize --resume submission-1
submissions 1
expect_calls 0 '^hdiutil create'
rm "$unsigned/FuzeVPN.app/Contents/foreign"
succeeds notarize --resume submission-1
submissions 2
expect_calls 1 '^ditto -c -k '
expect_calls 1 '^xcrun notarytool submit .*\.zip '
expect_calls 1 '^xcrun stapler staple .*\.app$'
expect_calls 1 '^xcrun notarytool submit .*\.dmg '
cmp "$ticket" "$FAKE_STATE/dmg/FuzeVPN.app/Contents/CodeResources" || fail "missing ticket in packaged application"

prepare "Resuming a DMG requires the submitted bytes, identifier and manifest"
rm -f "$dmg"
succeeds sign
printf 'true\n' > "$FAKE_STATE/pause-dmg"
stops_with "--resume submission-2" notarize
submissions 2
rm "$FAKE_STATE/pause-dmg"
cp "$dmg" "$work/submitted.dmg"
cp "$unsigned/SHA256SUMS" "$work/submitted.sum"
: > "$FAKE_STATE/log"
printf 'package of another build\n' > "$dmg"
stops_with "release bytes differ" notarize --resume submission-2
cp "$work/submitted.dmg" "$dmg"
cp "$FAKE_STATE/submission-2" "$FAKE_STATE/submission-3"
stops_with "submission does not match" notarize --resume submission-3
cp "$unsigned/release-material.json" "$work/manifest"
printf '\n' >> "$unsigned/release-material.json"
stops_with "submission does not match" notarize --resume submission-2
cp "$work/manifest" "$unsigned/release-material.json"
expect_calls 0 '^xcrun notarytool wait '
printf '%s\n' "$dmg" > "$FAKE_STATE/replace-during-wait"
stops_with "release bytes differ" notarize --resume submission-2
rm "$FAKE_STATE/replace-during-wait"
expect_calls 0 '^xcrun stapler staple '
cmp "$work/submitted.sum" "$unsigned/SHA256SUMS" || fail "stale submission rewrote the checksum"
cp "$work/submitted.dmg" "$dmg"
succeeds notarize --resume submission-2
succeeds notarize --resume submission-2
submissions 0
expect_calls 1 '^xcrun stapler staple '
[[ "$(cat "$dmg")" == 'dmg+ticket' ]] || fail "unexpected stapled image"
(cd "$unsigned" && shasum -a 256 -c SHA256SUMS) || fail "wrong final checksum"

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
