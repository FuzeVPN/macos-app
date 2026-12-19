# Development

## Prerequisites

- A Mac with macOS 14 or later (Apple silicon or Intel). The application
  itself runs on macOS 13 or later.
- Xcode 16.0 or later, opened once (`sudo xcodebuild -runFirstLaunch`) with
  its licence accepted. CI and releases use Xcode 16.4 (build 16F6), the
  version in `tools/dependency-pins.json`. A full Xcode is required: the
  command line tools alone cannot build the system extension.
- Git, `curl`, `unzip` and `/usr/bin/python3` (installed with Xcode).
- pkg-config (`brew install pkgconf`): vcpkg needs it to build OpenSSL and
  Asio for OpenVPN 3 Core.
- About 10 GB of free space for the toolchains, the native dependencies and
  the build outputs.

Everything else is downloaded by the bootstrap, at the versions and hashes of
`tools/dependency-pins.json`: Flutter 3.47.9 (Dart 3.13.7), Go 1.27.4 for the
host architecture and the locked Dart packages. The OpenVPN 3 Core native
dependencies are built from source by `tools/build-openvpn-deps.sh`.

## Prepare the toolchain

```sh
tools/bootstrap-macos.sh
source .toolchain/env.sh
```

The bootstrap:

1. checks Xcode (`tools/check-xcode.sh`; `--exact-xcode` requires the pinned
   version and build);
2. downloads `go1.27.4.darwin-<arch>.tar.gz`, verifies its SHA-256 and unpacks
   it into `.toolchain/go1.27.4`;
3. clones Flutter at tag 3.47.9 into `.toolchain/flutter`, then refuses any
   other commit than `c197ca5199e9ee5661e865596c9c07294dfab51c`, modified
   tracked files, or an engine revision other than the pinned one. An
   existing checkout is verified, never reset;
4. installs the Dart SDK of the pinned engine from a hash-verified archive and
   stamps it, so the `flutter` script never downloads an unverified SDK;
5. runs `flutter precache --macos`, then checks every `bin/cache` tree used by
   the build against its pinned tree digest and rebuilds a differing tree from
   the verified archives;
6. resolves the Dart packages with `flutter pub get --enforce-lockfile`;
7. writes `.toolchain/env.sh` (`PATH`, `PUB_CACHE`, `GOTOOLCHAIN=local`).

Options: `--offline` (reuse `.toolchain/` only), `--flutter-only`,
`--skip-flutter`, `--no-pub-get`, `--skip-xcode-check`. Every helper script
sources `tools/lib/common.sh` and reads the pins with `fuze_pin`.

### Darwin Flutter artifacts

The Flutter archives that do not depend on the host (patched SDK, engine
packages, Material fonts, Gradle wrapper) are pinned with the digests of the
Windows client. The darwin archives (Dart SDK, `darwin-x64*` engine
artifacts, font subsetting) and the tree digests of their `bin/cache`
destinations are pinned per host in `tools/dependency-pins.json`:
`darwin-arm64` for Apple silicon, `darwin-x64` for Intel.

The bootstrap rebuilds a destination the way the Flutter tool's
`ArtifactUpdater` does. It extracts the archives in the order of
`flutter_artifacts`, and before each one it deletes the entry named after the
last segment of the archive URL, without its extension. That is why the
`darwin-x64*` trees hold no `gen_snapshot`: `gen_snapshot.zip` removes the
binary that `artifacts.zip` installed just before it. The files the tool
deletes after extraction (`remove_basenames`) go as well.

How the current values were obtained:

- `darwin-arm64`: measured on the macOS CI after `flutter precache --macos`,
  then reproduced from the archives by the bootstrap. A second download on
  another network gave the same archive hashes.
- `darwin-x64`: eight archives are the ones Apple silicon uses, with the same
  hashes. The Intel Dart SDK, `artifacts.zip` and `font-subset.zip` were
  downloaded over HTTPS from the pinned engine revision, and their trees were
  computed with the bootstrap's own extraction. No Intel Mac has run the
  bootstrap with these values yet. The first one checks them: it stops if the
  archives do not produce the pinned trees.

#### After a Flutter upgrade

A new engine revision changes every darwin archive. Set their hashes and the
darwin tree digests to `null`, then record them on a trusted Mac of each
architecture:

```sh
rm -rf .toolchain/flutter/bin/cache .toolchain/downloads
tools/bootstrap-macos.sh --flutter-only --allow-unpinned-flutter-artifacts
tools/bootstrap-macos.sh --merge-recorded-flutter-pins
git diff tools/dependency-pins.json
```

With `--allow-unpinned-flutter-artifacts` (or
`FUZE_ALLOW_UNPINNED_FLUTTER_ARTIFACTS=1`), the bootstrap downloads unpinned
archives over HTTPS from the pinned engine revision, as the Flutter tool
itself would. It writes the measured hashes and tree digests to
`build/flutter-artifact-pins.darwin-<arch>.json`.

That mode never replaces a cache tree that `flutter precache --macos`
installed. The listed archives are extracted beside it, and its digest is
recorded only when they reproduce it exactly. Otherwise the bootstrap warns,
lists the entries found on one side only, keeps the Flutter tool's tree and
leaves the digest unrecorded. Correct the archive entries of that destination
in `flutter_artifacts` before pinning it.

Before committing the archive hashes, compare them with a second download
made on another network. The CI and the release workflow run the bootstrap
without that option, so they refuse unpinned archives.

## Build

```sh
tools/build-macos.sh --unsigned
```

`tools/build-macos.sh` checks the toolchain and Xcode, checks that
`macos/Runner.xcodeproj` matches `tools/xcode/generate_project.py`, builds the
native engines, runs `flutter build macos --release`, verifies the bundle
(`tools/check-bundle.sh`: identifiers, embedded system extension, universal
architectures, macOS 13.0 deployment target) and writes
`dist/macos/<version>/` with the application, a DMG and `SHA256SUMS`. An
existing output directory is never overwritten. Other options:
`--build-name`, `--build-number`, `--no-dmg`, `--offline`, and `--` followed
by arguments for `flutter build macos` (for example
`--dart-define=FUZEVPN_BROWSER_CLIENT_ID=<id>`).

The native engines can be built alone:

```sh
tools/build-native.sh                 # Go engine and OpenVPN dependencies
tools/build-native.sh --engine-only
tools/build-native.sh --openvpn-only
```

They land in `build/macos-native/{lib,include}` as universal archives. The
"Build native engines" phase of the PacketTunnel target calls the same script
with Xcode's architectures, so an Xcode build works too:

```sh
flutter build macos --config-only --debug
open macos/Runner.xcworkspace
```

Setting `FUZE_OPENVPN = NO` in `macos/Configs/Signing.local.xcconfig` builds
the extension without OpenVPN 3 Core and its dependencies.

### The Xcode project is generated

`macos/Runner.xcodeproj/project.pbxproj` is written by
`tools/xcode/generate_project.py`, which discovers the Swift, C and
Objective-C++ sources under `macos/Runner`, `macos/Shared`,
`macos/PacketTunnel` and `macos/RunnerTests`. After adding, moving or deleting
a source file, run:

```sh
python3 tools/xcode/generate_project.py
python3 tools/xcode/generate_project.py --check
```

Do not edit the project in Xcode's target editor; put build settings in the
`.xcconfig` files under `macos/Configs`, `macos/Runner/Configs` and
`macos/PacketTunnel/Configs`.

## Running the network extension

An unsigned build compiles and starts, but macOS refuses to activate its
system extension, so no tunnel can start. To test tunnels:

1. Create `macos/Configs/Signing.local.xcconfig` from
   `Signing.local.xcconfig.example` (it is ignored by Git). For daily work
   set `FUZE_SIGNING = development` with an **Apple Development** identity
   and development provisioning profiles that include the Network Extension
   (Packet Tunnel) and System Extension capabilities, for `com.fuzevpn.mac`
   and `com.fuzevpn.mac.tunnel` under your team. Development profiles grant
   `packet-tunnel-provider`, which `Runner/Development.entitlements` and
   `PacketTunnel/PacketTunnel-Development.entitlements` request; the
   Developer ID files request `packet-tunnel-provider-systemextension`.
   Build these with `flutter build macos --debug` or from Xcode
   (`tools/build-macos.sh` only makes unsigned and Developer ID builds).
   Releases use `FUZE_SIGNING = signed` and Developer ID (see
   [signed releases](releasing.md)).
2. Build, then copy `FuzeVPN.app` into `/Applications` and start it from
   there. macOS activates system extensions only from the Applications
   folder.
3. Approve the extension in **System Settings → General → Login Items &
   Extensions → Network Extensions** (macOS 13 and 14: **Privacy & Security**)
   and accept the VPN configuration.

FuzeVPN replaces the active extension when the bundled one has another
version or build number (`CFBundleShortVersionString` or `CFBundleVersion`);
the same version and build keep the running extension and its tunnel
session. Give each test build a new build number
(`tools/build-macos.sh --build-number <n>`) so that its extension is
installed. `systemextensionsctl list` shows the active and waiting versions.
`systemextensionsctl developer on` lifts the Applications folder requirement
but needs System Integrity Protection disabled; use it only on a dedicated
test Mac. [Network protection](network-protection.md#recovering-the-network-without-the-application)
explains how to get the network back if a test leaves the kill switch on.

## Checks

```sh
flutter pub get --enforce-lockfile
flutter analyze --no-pub
dart run tool/l10n/generate_catalogs.dart --check
flutter test --no-pub
```

The Flutter tests run the shared suite in Windows mode by default
(`test/flutter_test_config.dart`); the macOS-mode tests set
`PlatformFeatures.debugOverride` themselves, so the whole suite runs on any
host. To keep the tests away from your own profile, run them with a temporary
profile:

```sh
profile="$(mktemp -d)"; mkdir -p "$profile/temp"
LOCALAPPDATA="$profile" TMPDIR="$profile/temp/" flutter test --no-pub
```

`test/dependency_lock_test.dart` checks the pins, the Go module requirements,
the workflows (actions pinned by commit, the Flutter clone) and, once built,
the native dependency versions (`FUZEVPN_REQUIRE_NATIVE_DEPENDENCIES` names
the triplet that must exist).

Go engine:

```sh
cd macos/engine
GOFLAGS=-mod=readonly go vet ./...
GOFLAGS=-mod=readonly go test -race -count=1 ./...
for arch in arm64 amd64; do GOOS=darwin GOARCH=$arch CGO_ENABLED=0 go vet ./...; done
cd ../..
tools/build-engine.sh --test-only    # patched Xray-core and the Stealth version stamp
```

The plain `go test` uses the unpatched Xray-core module; the engine that is
linked, and its Xray contract tests, need the patched copy that
`tools/build-engine.sh` stages and verifies.

Without a Mac, the Flutter checks above, the `CGO_ENABLED=0` `go vet` loop for
both darwin architectures and `python3 tools/xcode/generate_project.py --check`
run on any host; the CI of a pull request runs the rest.

Swift unit tests (`macos/RunnerTests`, hosted in the application; they cover
the wire format of `macos/Shared/TunnelIPC.swift`):

```sh
flutter build macos --config-only --debug --no-pub
xcodebuild test -workspace macos/Runner.xcworkspace -scheme Runner \
  -configuration Debug -destination 'platform=macOS' \
  -parallel-testing-enabled NO CODE_SIGNING_ALLOWED=NO
```

The host application enforces a single instance, so the tests run in one
process (`-parallel-testing-enabled NO`); quit any running FuzeVPN first.

Bundle checks of a build: `tools/check-bundle.sh <FuzeVPN.app>`, with
`--signed --team <Team ID>` for a Developer ID build and `--notarized` after
stapling.

## Continuous integration

`.github/workflows/ci.yml` runs without any secret. Every job, the Intel
engine included, runs on each push to `main`, each pull request, each version
tag and each manual run; changes to the documentation alone are skipped
([when each job runs](ci-costs.md#when-each-job-runs)):

| Job | Runner | Checks |
| --- | --- | --- |
| Build scripts, pins and Xcode project | `ubuntu-latest` | `bash -n` of every script, the pins JSON, `generate_project.py --check` |
| Flutter, analysis and translations | `macos-15` | pinned Flutter, `flutter analyze`, catalog check, reviewed-translation import check (PowerShell 7), Flutter tests |
| Go engine | `macos-15` (arm64), `macos-15-intel` (amd64) | pinned Go, `go mod verify`, `go vet`, `go test -race`, `go vet` without cgo for both darwin architectures, `tools/build-engine.sh --test-only` (patched Xray-core) |
| Unsigned universal application and Swift tests | `macos-15` | pinned Xcode, native engines, native dependency lock test, `tools/build-macos.sh --unsigned`, RunnerTests, unsigned DMG artifact (not for pull requests from forks) |

Standard GitHub-hosted runners are free for a public repository.
[CI costs](ci-costs.md) explains how to run the checks by hand and what would
change if the repository became private again.

`.github/workflows/codeql.yml` analyses the workflows and the first-party C
code. Every action is pinned to a full commit SHA with its version in a
comment, and Dependabot proposes action updates after a seven-day cooldown;
Dart packages and Go modules receive security updates only
(`.github/dependabot.yml`).

Public CI cannot test a tunnel: an unsigned build cannot activate the system
extension and hosted runners have no user to approve it. Tunnel tests run on a
signed build on a test Mac, as described in [signed releases](releasing.md).

## Updating pinned toolchains

Change a pin only with its publisher's digest, in a dedicated change that
explains the update:

- **Flutter**: `flutter.*` (tag, commit, engine, Dart version), the inline
  clones in `.github/workflows/*.yml`, the pubspec SDK constraints, then
  record the new darwin artifacts as above and refresh the universal ones.
- **Go**: `go.version` and both `go.darwin.*` archives (SHA-256 from
  <https://go.dev/dl/>), and the `go` directive of `macos/engine/go.mod`.
- **Xcode**: `xcode.version`, `xcode.build` and `xcode.path` (the image of the
  `macos-15` runner must provide it).
- **Go modules and Xray-core**: `macos/engine/go.mod` and `go.sum`,
  `go_modules` and `xray` in the pins, and the patched-file digests checked by
  `tools/build-engine.sh`.
- **OpenVPN dependencies**: the vcpkg baseline and the overlays in
  `third_party/openvpn3-core`, and `openvpn_dependencies` in the pins.
