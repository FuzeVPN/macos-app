#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Builds the universal (Apple silicon and Intel) release of FuzeVPN for macOS
# and packages it:
#
#   dist/macos/<version>/FuzeVPN.app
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
#   --no-dmg                build and verify the application only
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

[[ "$(uname -s)" == "Darwin" ]] || fuze_die "the macOS application can only be built on macOS"
fuze_require git shasum hdiutil ditto codesign xcrun plutil

app_name="$(fuze_pin macos.app_name)"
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
cleanup() {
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

# collect_notices <directory> <strict>: copies the licences and notices every
# distribution carries (the Licenses folder of the DMG; Flutter's NOTICES.Z
# stays inside the application). With <strict> = 1 (Developer ID builds) a
# missing third-party notice fails the packaging.
collect_notices() {
  local target="$1" strict="$2" missing=() port found candidate
  mkdir -p "$target"
  cp "$FUZE_ROOT/LICENSE" "$target/LICENSE-MPL-2.0.txt"
  cp "$FUZE_ROOT/LICENSING.md" "$FUZE_ROOT/THIRD_PARTY_NOTICES.md" "$target/"
  cp "$FUZE_ROOT/licenses/"*.txt "$target/"
  cp "$FUZE_ROOT/assets/fonts/Archivo-OFL.txt" "$target/"
  cp "$FUZE_ROOT/third_party/flags/NOTICE.md" "$target/Flags-NOTICE.md"
  cp "$FUZE_ROOT/third_party/tray_manager/LICENSE" "$target/tray_manager-LICENSE.txt"
  cp "$FUZE_ROOT/third_party/tray_manager/FUZEVPN-PATCHES.md" "$target/tray_manager-FUZEVPN-PATCHES.md"

  # Go engine: amneziawg-go, Xray-core, the Go runtime and linked modules,
  # and the GNU GPL text that the LGPL of a linked module supplements
  # (collected by tools/build-engine.sh).
  found=""
  for candidate in "$FUZE_ROOT/build/notices/fuzeengine" "$FUZE_NATIVE_DIR/notices/fuzeengine"; do
    if [[ -f "$candidate/fuzeengine-NOTICES.txt" && -f "$candidate/GPL-3.0.txt" ]]; then found="$candidate"; break; fi
  done
  if [[ -n "$found" ]]; then
    ditto "$found" "$target/fuzeengine"
  else
    missing+=("Go engine module notices and GNU GPL text (build/notices/fuzeengine, run tools/build-engine.sh)")
  fi

  if [[ "$strict" == "1" || "$(signing_value FUZE_OPENVPN)" != "NO" ]]; then
    cp "$FUZE_ROOT/third_party/openvpn3-core/LICENSE.md" "$target/OpenVPN3-LICENSE.md"
    cp "$FUZE_ROOT/third_party/openvpn3-core/LICENSES/MPL-2.0.txt" "$target/OpenVPN3-MPL-2.0.txt"
    cp "$FUZE_ROOT/third_party/openvpn3-core/FUZEVPN-PINNED-VERSION.txt" "$target/OpenVPN3-version.txt"
    for port in openssl asio lz4 fmt xxhash; do
      found=""
      for candidate in "$FUZE_NATIVE_DIR/notices/$port-copyright.txt" \
                       "$FUZE_NATIVE_DIR/share/$port/copyright" \
                       "$FUZE_ROOT"/third_party/openvpn3-core/vcpkg_installed/*/share/"$port"/copyright; do
        if [[ -f "$candidate" ]]; then found="$candidate"; break; fi
      done
      if [[ -n "$found" ]]; then
        cp "$found" "$target/$port-copyright.txt"
      else
        missing+=("$port licence")
      fi
    done
    # The OpenVPN 3 Core source of this build, with its patches, licence
    # notices and build recipes (MPL-2.0 option).
    if openvpn_source_is_committed; then
      git -C "$FUZE_ROOT" archive --format=zip --prefix=openvpn3-core/ \
        --output="$target/OpenVPN3-corresponding-source.zip" "HEAD:$openvpn_source"
    else
      missing+=("the OpenVPN 3 Core source ($openvpn_source differs from the commit, or this is not a Git checkout)")
    fi
  fi

  if [[ ${#missing[@]} -gt 0 ]]; then
    for candidate in "${missing[@]}"; do
      printf 'warning: missing third-party notice: %s\n' "$candidate" >&2
    done
    [[ "$strict" == "1" ]] && fuze_die "a distributed build must carry every third-party notice"
  fi
  return 0
}

package() {
  local directory="$1" app="$1/$app_name.app" version dmg root
  [[ -d "$app" ]] || fuze_die "missing $app"
  version="$(plutil -extract CFBundleShortVersionString raw -o - "$app/Contents/Info.plist")"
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
  fi
  root="$(mktemp -d "${TMPDIR:-/tmp}/fuzevpn-dmg.XXXXXX")"
  dmg_root="$root"
  ditto "$app" "$root/$app_name.app"
  ln -s /Applications "$root/Applications"
  if [[ -n "$identity" ]]; then
    collect_notices "$root/Licenses" 1
  else
    collect_notices "$root/Licenses" 0
  fi
  rm -f "$dmg"
  hdiutil create -quiet -volname "$app_name" -srcfolder "$root" -fs HFS+ -format UDZO -ov "$dmg"
  if [[ -n "$identity" ]]; then
    sign_code "$identity" "$dmg"
    codesign --verify --strict --verbose=2 "$dmg"
  fi
  hdiutil verify -quiet "$dmg"
  rm -rf "$root"
  dmg_root=""
  (cd "$directory" && rm -f SHA256SUMS && shasum -a 256 -- *.dmg > SHA256SUMS)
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
  if [[ "$make_dmg" == "1" ]]; then
    openvpn_source_is_committed \
      || fuze_die "the DMG carries the committed source of OpenVPN 3 Core: commit or remove the changes of $openvpn_source (git status), in a Git checkout"
  fi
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
[[ -n "$app_version" ]] || fuze_die "no version in pubspec.yaml"

# refuse_existing_output <directory>: checked before the build, which is long,
# and again before writing.
refuse_existing_output() {
  [[ ! -e "$1" ]] || fuze_die "$1 already exists; existing output directories are never overwritten: move or delete it to build this version again"
}
refuse_existing_output "$FUZE_ROOT/dist/macos/$app_version"

bash "$FUZE_ROOT/tools/build-native.sh"

pub_arguments=(pub get --enforce-lockfile)
[[ "$offline" == "1" ]] && pub_arguments+=(--offline)
flutter "${pub_arguments[@]}"

build_arguments=(build macos --release --no-pub "--dart-define=FUZEVPN_VERSION=$app_version")
[[ -n "$build_name" ]] && build_arguments+=("--build-name=$build_name")
[[ -n "$build_number" ]] && build_arguments+=("--build-number=$build_number")
flutter "${build_arguments[@]}" "${flutter_arguments[@]+"${flutter_arguments[@]}"}"

built="$FUZE_ROOT/build/macos/Build/Products/Release/$app_name.app"
[[ -d "$built" ]] || fuze_die "flutter build macos did not produce $built"
if [[ "$signed" == "1" ]]; then
  finalize_signatures "$built"
fi

check_arguments=("$built")
if [[ "$signed" == "1" ]]; then
  check_arguments+=(--signed)
  [[ -n "$team" ]] && check_arguments+=(--team "$team")
fi
bash "$FUZE_ROOT/tools/check-bundle.sh" "${check_arguments[@]}"

version="$(plutil -extract CFBundleShortVersionString raw -o - "$built/Contents/Info.plist")"
output="$FUZE_ROOT/dist/macos/$version"
refuse_existing_output "$output"
mkdir -p "$output"
ditto "$built" "$output/$app_name.app"
if [[ "$make_dmg" == "1" ]]; then
  package "$output"
fi
fuze_log "Output: $output"
if [[ "$signed" == "1" ]]; then
  fuze_log "Next: tools/notarize-macos.sh $output"
fi
