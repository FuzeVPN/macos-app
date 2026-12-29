#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Builds the universal (Apple silicon and Intel) release of FuzeVPN for macOS
# and packages it:
#
#   dist/macos/<version>/FuzeVPN.app
#   dist/macos/<version>/Licenses/
#   dist/macos/<version>/release-material.json
#   dist/macos/<version>/FuzeVPN-<version>-macos-universal.dmg
#                         (the application, an Applications link and a
#                         Licenses folder with every licence and notice)
#   dist/macos/<version>/SHA256SUMS
#
# Steps: toolchain check (tools/bootstrap-macos.sh must have run), Xcode
# check, Xcode project check (tools/xcode/generate_project.py --check), native
# engines (tools/build-native.sh), `flutter build macos --release`, bundle
# verification (tools/check-bundle.sh), DMG creation with hdiutil, checksums.
#
# Signing: when macos/Configs/Signing.local.xcconfig sets FUZE_SIGNING =
# signed, Xcode signs the application and the system extension with the
# Developer ID identity and provisioning profiles named there (without the
# get-task-allow entitlement Xcode injects into ordinary builds). The script
# then signs again, from the inside out, every framework and library the
# Flutter embedding copied into the bundle, the system extension and the
# application, each with a secure timestamp and the hardened runtime and with
# the entitlements Xcode produced, as notarization requires. The DMG is
# signed with the same identity. Without the signing configuration (or with
# --unsigned, which overrides it) the build is ad hoc signed with the
# unrestricted entitlements: it starts, but macOS refuses to activate its
# system extension, and it must not be distributed. The release workflow signs
# such a build with tools/sign-macos.sh, in a job that builds nothing. Notarize
# a signed build with tools/notarize-macos.sh. See docs/releasing.md.
#
# Build settings reach xcodebuild through the Flutter tool, which turns every
# FLUTTER_XCODE_<SETTING> environment variable into a command-line setting
# (above every xcconfig file). The script clears inherited FLUTTER_XCODE_*
# variables and sets only its own.
#
# Options:
#   --unsigned              ignore Signing.local.xcconfig (ad hoc build)
#   --signed                fail unless the signing configuration is present
#   --build-name <x.y.z>    CFBundleShortVersionString (default: pubspec.yaml)
#   --build-number <n>      CFBundleVersion (default: pubspec.yaml)
#   --offline               resolve packages and native sources offline
#   --no-dmg                prepare the application and notices without a DMG
#   --package-only <dir>    only (re)create the DMG and checksums from
#                           <dir>/FuzeVPN.app (used after stapling)
#   --exact-xcode           require the pinned Xcode version and build
#   -h, --help              show this help
#   -- <arguments>          passed to flutter build macos (for example
#                           --dart-define=FUZEVPN_BROWSER_CLIENT_ID=...)

source "$(dirname "$0")/lib/common.sh"
source "$FUZE_ROOT/tools/lib/signing.sh"

usage() { sed -n '4,/^$/{s/^# \{0,1\}//;p;}' "$0"; }

signing_mode=auto
build_name=""
build_number=""
offline=0
make_dmg=1
package_only=""
exact_xcode=0
flutter_arguments=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --unsigned) signing_mode=unsigned ;;
    --signed) signing_mode=signed ;;
    --build-name) shift; build_name="${1:-}" ;;
    --build-number) shift; build_number="${1:-}" ;;
    --offline) offline=1 ;;
    --no-dmg) make_dmg=0 ;;
    --package-only) shift; package_only="${1:-}" ;;
    --exact-xcode) exact_xcode=1 ;;
    -h|--help) usage; exit 0 ;;
    --) shift; flutter_arguments=("$@"); break ;;
    *) fuze_die "unknown option $1 (see --help)" ;;
  esac
  shift
done

version_override() {
  fuze_die "set the application version with --build-name or --build-number before --"
}

# Flutter appends these comma-separated compiler options after Dart defines.
# A value may follow -D or --define as the next entry, even in a repeated list.
check_front_end_options() {
  local reserved='(^|,)(-D|--define=)?FUZEVPN_VERSION(=|,|$)'
  [[ ! "$1" =~ $reserved ]] || version_override
}

front_end_value=0
for argument in "${flutter_arguments[@]+"${flutter_arguments[@]}"}"; do
  if [[ "$front_end_value" == 1 ]]; then
    check_front_end_options "$argument"
    front_end_value=0
  fi
  case "$argument" in
    --pub|--pub=*|--version-check|--version-check=*)
      [[ "$offline" != 1 ]] || fuze_die "$argument is incompatible with --offline" ;;
    --config-only|--config-only=*|--debug|--profile|--help|-h|--version)
      fuze_die "$argument cannot produce the requested release application" ;;
    --extra-front-end-options|--ExtraFrontEndOptions) front_end_value=1 ;;
    --extra-front-end-options=*|--ExtraFrontEndOptions=*) check_front_end_options "${argument#*=}" ;;
    --build-name|--build-name=*|--build-number|--build-number=*) version_override ;;
    *)
      case "$argument" in
        --dart-define=*|--DartDefines=*) definition="${argument#*=}" ;;
        -D*) definition="${argument#-D}" ;;
        *) definition="$argument" ;;
      esac
      [[ "${definition%%=*}" != FUZEVPN_VERSION ]] || version_override ;;
  esac
done

[[ "$(uname -s)" == "Darwin" ]] || fuze_die "the macOS application can only be built on macOS"
fuze_require git shasum hdiutil ditto codesign xcrun plutil

app_name="$(fuze_pin macos.app_name)"
[[ -n "$app_name" && "$app_name" != */* ]] || fuze_die "invalid application name"
signing_file="$FUZE_ROOT/macos/Configs/Signing.local.xcconfig"

# Reads "KEY = value" from Signing.local.xcconfig (last assignment wins,
# without a // comment).
signing_value() {
  [[ -f "$signing_file" ]] || return 0
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*\\(.*\\)\$/\\1/p" "$signing_file" | tail -n 1 \
    | sed -e 's|//.*$||' -e 's/[[:space:]]*$//'
}

signed=0
if [[ "$signing_mode" != "unsigned" && "$(signing_value FUZE_SIGNING)" == "signed" ]]; then
  signed=1
fi
if [[ -z "$package_only" && "$signing_mode" == "signed" && "$signed" != "1" ]]; then
  fuze_die "signing was requested but $signing_file does not set FUZE_SIGNING = signed (see macos/Configs/Signing.local.xcconfig.example)"
fi
team="$(signing_value DEVELOPMENT_TEAM)"

# entitlements_of <bundle> <file>: writes the entitlements of its signature,
# minus get-task-allow.
entitlements_of() {
  local bundle="$1" entitlements="$2"
  codesign --display --entitlements - --xml "$bundle" > "$entitlements" 2>/dev/null \
    || fuze_die "could not read the entitlements of $bundle"
  [[ -s "$entitlements" ]] || fuze_die "$bundle was signed without entitlements"
  /usr/libexec/PlistBuddy -c 'Delete :com.apple.security.get-task-allow' "$entitlements" >/dev/null 2>&1 || true
  plutil -lint "$entitlements" >/dev/null || fuze_die "unreadable entitlements of $bundle"
}

# finalize_signatures <FuzeVPN.app>: Developer ID builds only. The Flutter
# embedding phase signs App.framework and FlutterMacOS.framework without a
# secure timestamp, which notarization rejects. Signs the whole application
# again with the certificate that Xcode used and with the entitlements Xcode
# signed each bundle with. Embedded provisioning profiles stay in place.
finalize_signatures() {
  local app="$1" identity certificate extension
  identity="$(signing_identity_of "$app")"
  [[ -n "$identity" ]] || fuze_die "$app is not signed with a Developer ID Application certificate"
  certificate="$(signing_certificate_of "$app")"
  extension="$(tunnel_extension_of "$app")"
  [[ -d "$extension" ]] || fuze_die "the system extension is missing: $extension"
  sign_work="$(mktemp -d "${TMPDIR:-/tmp}/fuzevpn-sign.XXXXXX")"
  entitlements_of "$extension" "$sign_work/extension.entitlements"
  entitlements_of "$app" "$sign_work/application.entitlements"
  sign_application "$app" "$certificate" "$sign_work/application.entitlements" "$sign_work/extension.entitlements"
  rm -rf "$sign_work"
  sign_work=""
  fuze_log "Signed with $identity, certificate $certificate (secure timestamp, hardened runtime)"
}

dmg_root=""
sign_work=""
previous_product=""
native_snapshot=""
cleanup() {
  if [[ -n "$native_snapshot" ]]; then rm -rf "$native_snapshot"; fi
  if [[ -n "$previous_product" ]]; then
    if [[ ! -e "$built" && -d "$previous_product/$app_name.app" ]]; then
      mv "$previous_product/$app_name.app" "$built"
    fi
    rm -rf "$previous_product"
  fi
  if [[ -n "$dmg_root" ]]; then rm -rf "$dmg_root"; fi
  if [[ -n "$sign_work" ]]; then rm -rf "$sign_work"; fi
}
trap cleanup EXIT

openvpn_source=third_party/openvpn3-core

# Whether the OpenVPN 3 Core source on disk is the one of the commit. The
# package carries the committed files, never a copy of the directory: a file
# that Git ignores, such as a connection profile or a key, stays on this Mac.
openvpn_source_is_committed() {
  local changes
  changes="$(git -C "$FUZE_ROOT" status --porcelain -- "$openvpn_source" 2>/dev/null)" || return 1
  [[ -z "$changes" ]] && git -C "$FUZE_ROOT" rev-parse --verify --quiet "HEAD:$openvpn_source" >/dev/null
}

package() {
  local directory="$1" app="$1/$app_name.app" version dmg root
  [[ -d "$app" ]] || fuze_die "missing $app"
  version="$(plutil -extract CFBundleShortVersionString raw -o - "$app/Contents/Info.plist")"
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fuze_die "invalid application version: $version"
  # The DMG is signed when the application carries a Developer ID signature
  # (also after stapling, with --package-only), never otherwise, and with the
  # same certificate unless FUZE_DMG_SIGN_IDENTITY names another identity.
  local identity=""
  if [[ "$signing_mode" != "unsigned" ]]; then
    identity="${FUZE_DMG_SIGN_IDENTITY:-}"
    if [[ -z "$identity" && -n "$(signing_identity_of "$app")" ]]; then
      identity="$(signing_certificate_of "$app")"
    fi
  fi
  dmg="$directory/$app_name-$version-macos-universal.dmg"
  if [[ -z "$identity" ]]; then
    [[ "$signing_mode" == "signed" ]] && fuze_die "$app has no Developer ID signature"
    dmg="$directory/$app_name-$version-macos-universal-unsigned.dmg"
  else
    # A certificate for the disk image says nothing about the app inside.
    bash "$FUZE_ROOT/tools/check-bundle.sh" "$app" --signed
    /usr/bin/python3 -I "$FUZE_ROOT/tools/release-material.py" "$directory"
  fi
  check_image_directory "$dmg"
  root="$(mktemp -d "${TMPDIR:-/tmp}/fuzevpn-dmg.XXXXXX")"
  dmg_root="$root"
  ditto "$app" "$root/$app_name.app"
  ln -s /Applications "$root/Applications"
  ditto "$directory/Licenses" "$root/Licenses"
  rm -f "$dmg"
  hdiutil create -quiet -volname "$app_name" -srcfolder "$root" -fs HFS+ -format UDZO -ov "$dmg"
  if [[ -n "$identity" ]]; then
    sign_code "$identity" "$dmg"
    codesign --verify --strict --verbose=2 "$dmg"
  fi
  hdiutil verify -quiet "$dmg"
  rm -rf "$root"
  dmg_root=""
  (cd "$directory" && rm -f SHA256SUMS && shasum -a 256 -- "${dmg##*/}" > SHA256SUMS)
  fuze_log "Package: $dmg"
}

if [[ -n "$package_only" ]]; then
  [[ -d "$package_only" ]] || fuze_die "$package_only is not a directory"
  package "$(cd "$package_only" && pwd)"
  exit 0
fi

# Toolchain prepared by tools/bootstrap-macos.sh; never another SDK.
flutter_root="$FUZE_TOOLCHAIN/flutter"
go_version="$(fuze_pin go.version)"
goroot="$FUZE_TOOLCHAIN/go$go_version"
[[ -x "$flutter_root/bin/flutter" ]] || fuze_die "run tools/bootstrap-macos.sh before building; this script never selects a different Flutter SDK"
[[ -x "$goroot/bin/go" ]] || fuze_die "run tools/bootstrap-macos.sh before building; Go $go_version is missing"
[[ "$(git -C "$flutter_root" rev-parse HEAD)" == "$(fuze_pin flutter.commit)" ]] || fuze_die "the Flutter checkout is not the pinned revision"
[[ -z "$(git -C "$flutter_root" status --porcelain --untracked-files=no)" ]] || fuze_die "tracked Flutter sources are modified"
[[ "$(cat "$flutter_root/bin/cache/engine-dart-sdk.stamp" 2>/dev/null)" == "$(fuze_pin flutter.engine)" ]] \
  || fuze_die "the pinned Dart SDK is not installed; run tools/bootstrap-macos.sh"
export PATH="$flutter_root/bin:$goroot/bin:$PATH"
export PUB_CACHE="${PUB_CACHE:-$FUZE_TOOLCHAIN/pub-cache}"
export GOTOOLCHAIN=local
export FLUTTER_SUPPRESS_ANALYTICS=true
export DART_SUPPRESS_ANALYTICS=true
export FUZE_OFFLINE="$offline"
unset FLUTTER_STORAGE_BASE_URL FLUTTER_PREBUILT_ENGINE_VERSION FLUTTER_REALM
# The universal build: both architectures, whatever the host.
unset ARCHS

# Settings passed to xcodebuild by the Flutter tool (FLUTTER_XCODE_<SETTING>
# becomes <SETTING>=<value>, above every xcconfig file): only these.
while IFS= read -r variable; do
  unset "$variable"
done < <(env | sed -n 's/^\(FLUTTER_XCODE_[A-Za-z0-9_]*\)=.*$/\1/p')
if [[ "$signed" == "1" ]]; then
  # Licenses/OpenVPN3-version.txt states that the vcpkg tool of the OpenVPN
  # dependencies is built from source.
  [[ "${FUZE_VCPKG_TOOL:-source}" == "source" ]] \
    || fuze_die "signed builds build the vcpkg tool from source: unset FUZE_VCPKG_TOOL"
  # Building without OpenVPN is a development option.
  case "$(signing_value FUZE_OPENVPN)" in
    ""|YES) ;;
    *) fuze_die "signed builds include OpenVPN: remove FUZE_OPENVPN from $signing_file" ;;
  esac
  openvpn_source_is_committed \
    || fuze_die "the DMG carries the committed source of OpenVPN 3 Core: commit or remove the changes of $openvpn_source (git status), in a Git checkout"
  # Ordinary (non-archive) builds would otherwise carry get-task-allow,
  # which notarization refuses.
  export FLUTTER_XCODE_CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO
else
  # Ad hoc signature and unrestricted entitlements, even when
  # Signing.local.xcconfig names a signing identity (--unsigned).
  export FLUTTER_XCODE_FUZE_SIGNING=unsigned
  export FLUTTER_XCODE_CODE_SIGN_IDENTITY=-
  export FLUTTER_XCODE_DEVELOPMENT_TEAM=
  export FLUTTER_XCODE_PROVISIONING_PROFILE_SPECIFIER=
  export FLUTTER_XCODE_FUZE_TUNNEL_PROVISIONING_PROFILE=
  export FLUTTER_XCODE_OTHER_CODE_SIGN_FLAGS=
fi

if [[ "$exact_xcode" == "1" ]]; then
  bash "$FUZE_ROOT/tools/check-xcode.sh" --exact
else
  bash "$FUZE_ROOT/tools/check-xcode.sh"
fi
/usr/bin/python3 "$FUZE_ROOT/tools/xcode/generate_project.py" --check

cd "$FUZE_ROOT"
if [[ "$signed" == "1" ]]; then
  fuze_log "Signed build for team ${team:-<unset>} (macos/Configs/Signing.local.xcconfig)"
else
  fuze_log "Unsigned build: not for distribution (see docs/development.md)"
fi

# The version of the application, CFBundleShortVersionString; the Dart side
# reports the same one.
app_version="$build_name"
if [[ -z "$app_version" ]]; then
  app_version="$(sed -n 's/^version:[[:space:]]*\([^+[:space:]]*\).*/\1/p' "$FUZE_ROOT/pubspec.yaml" | head -n 1)"
fi
[[ "$app_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fuze_die "invalid application version: $app_version"
if [[ -z "$build_number" ]]; then
  build_number="$(sed -n 's/^version:[[:space:]]*[^+]*+\([0-9][0-9]*\).*$/\1/p' "$FUZE_ROOT/pubspec.yaml")"
fi
[[ "$build_number" =~ ^[0-9]+$ ]] || fuze_die "invalid build number: $build_number"
revision="$(git rev-parse --verify HEAD 2>/dev/null || echo unversioned)"
export FLUTTER_XCODE_FUZE_BUILD_REVISION="$revision"

# refuse_existing_output <directory>: checked before the build, which is long,
# and again before writing.
refuse_existing_output() {
  [[ ! -e "$1" ]] || fuze_die "$1 already exists; existing output directories are never overwritten: move or delete it to build this version again"
}
refuse_existing_output "$FUZE_ROOT/dist/macos/$app_version"

# Flutter writes a fixed Release product even for different requested
# versions. Hold the lock through verification and the copy into dist.
mkdir -p "$FUZE_ROOT/build"
exec 8>>"$FUZE_ROOT/build/.macos-release.lock"
/usr/bin/python3 -I -c 'import fcntl, sys
try: fcntl.flock(8, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError: sys.exit("another macOS release build is in progress")'

if [[ "$offline" == "1" ]]; then fuze_require_offline_flutter "$flutter_root"; fi
if [[ "$(signing_value FUZE_OPENVPN)" == "NO" ]]; then
  bash "$FUZE_ROOT/tools/build-native.sh" --engine-only
else
  bash "$FUZE_ROOT/tools/build-native.sh"
fi

pub_arguments=(pub get --enforce-lockfile)
[[ "$offline" == "1" ]] && pub_arguments=(--no-version-check "${pub_arguments[@]}" --offline)
flutter "${pub_arguments[@]}"

build_arguments=(build macos --release --no-pub)
[[ -n "$build_name" ]] && build_arguments+=("--build-name=$build_name")
# Keep all mandatory options before any forwarded separator or option awaiting
# a value. Flutter gives explicit defines precedence over those from files.
build_arguments+=("--build-number=$build_number" "--dart-define=FUZEVPN_VERSION=$app_version")
[[ "$offline" == "1" ]] && build_arguments=(--no-version-check "${build_arguments[@]}")
native_snapshot="$(mktemp -d "$FUZE_ROOT/build/.macos-native.XXXXXX")"
export FLUTTER_XCODE_FUZE_XCODE_NATIVE_DIR="$native_snapshot"
# Use the same vcpkg tool for the initial build and the Xcode phase.
export FLUTTER_XCODE_FUZE_VCPKG_TOOL="${FUZE_VCPKG_TOOL:-source}"

# A successful Flutter invocation can leave an earlier Release product
# untouched. Remove only the previous generated bundle from the expected path.
built="$FUZE_ROOT/build/macos/Build/Products/Release/$app_name.app"
if [[ -e "$built" || -L "$built" ]]; then
  [[ -d "$built" && ! -L "$built" ]] || fuze_die "unexpected build product $built"
  [[ "$(cd "${built%/*}" && pwd -P)" == "$(cd "$FUZE_ROOT" && pwd -P)/build/macos/Build/Products/Release" ]] \
    || fuze_die "refusing to move a product outside the build directory"
  previous_product="$(mktemp -d "${built%/*}/.previous.XXXXXX")"
  mv "$built" "$previous_product/"
fi
flutter "${build_arguments[@]}" "${flutter_arguments[@]+"${flutter_arguments[@]}"}"

[[ -d "$built" && ! -L "$built" ]] || fuze_die "flutter build macos did not produce $built"
for field in "CFBundleShortVersionString:$app_version" "CFBundleVersion:$build_number" "FuzeBuildRevision:$revision"; do
  actual="$(plutil -extract "${field%%:*}" raw -o - "$built/Contents/Info.plist")"
  [[ "$actual" == "${field#*:}" ]] || fuze_die "unexpected ${field%%:*} '$actual', expected ${field#*:}"
done
[[ "$revision" == "$(git rev-parse --verify HEAD 2>/dev/null || echo unversioned)" ]] \
  || fuze_die "the checkout changed during the build"
if [[ "$signed" == "1" ]]; then
  finalize_signatures "$built"
fi

check_arguments=("$built")
if [[ "$signed" == "1" ]]; then
  check_arguments+=(--signed)
  [[ -n "$team" ]] && check_arguments+=(--team "$team")
fi
bash "$FUZE_ROOT/tools/check-bundle.sh" "${check_arguments[@]}"

output="$FUZE_ROOT/dist/macos/$app_version"
refuse_existing_output "$output"
mkdir -p "$FUZE_ROOT/dist/macos"
mkdir "$output"
ditto "$built" "$output/$app_name.app"
material_arguments=("$output" --record --native "$native_snapshot")
if [[ "$signed" != "1" ]]; then
  material_arguments+=(--development)
  if [[ "$(signing_value FUZE_OPENVPN)" == "NO" ]]; then
    material_arguments+=(--no-openvpn)
  fi
fi
/usr/bin/python3 -I "$FUZE_ROOT/tools/release-material.py" "${material_arguments[@]}"
if [[ "$make_dmg" == "1" ]]; then
  package "$output"
fi
fuze_log "Output: $output"
if [[ "$signed" == "1" ]]; then
  fuze_log "Next: tools/notarize-macos.sh $output"
fi
