# Development

## Prerequisites

- A Mac (Apple silicon or Intel) with macOS 14.5 or later, which Xcode 16.0
  needs, or macOS 15.3 or later for Xcode 16.4. The application itself runs on
  macOS 13 or later.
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
`tools/dependency-pins.json`: Flutter 3.47.9 (Dart 3.13.7), Go 1.27.5 for the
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
2. downloads `go1.27.5.darwin-<arch>.tar.gz`, verifies its SHA-256 and unpacks
   it into `.toolchain/go1.27.5`;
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

An offline bootstrap or build checks the Flutter launcher snapshot and
stamp, the tool's lockfile and cached packages, engine metadata, and the
universal and macOS artifact stamps before running Flutter. An offline
bootstrap first restores missing pinned trees from local downloads. Local
archives must match their pins even if Flutter already has the extracted
files. Run the bootstrap online once to populate incomplete caches.

### Darwin Flutter artifacts

The Flutter archives that do not depend on the host (patched SDK, engine
packages, Material fonts, Gradle wrapper) are pinned with the digests of the
Windows client. The darwin archives (Dart SDK, `darwin-x64*` engine
artifacts, font subsetting) and the tree digests of their `bin/cache`
destinations are pinned per host in `tools/dependency-pins.json`:
`darwin-arm64` for Apple silicon, `darwin-x64` for Intel.

Before reusing a cache or measuring new hashes, the bootstrap checks the
archive URLs and their order for each destination against the list in
`host_artifacts` in `tools/bootstrap-macos.sh`. When upgrading Flutter,
compare that list with the SDK's `packages/flutter_tools/lib/src/flutter_cache.dart`
and update it along with the pins if the SDK changes its downloads.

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

The merge accepts a single measurement of the complete manifest for that
host. If a comparison fails or you change an archive entry, repeat the
measurement before merging. Each attempt replaces the previous record.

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
`dist/macos/<version>/` with the application, a `Licenses` snapshot,
`release-material.json`, a DMG and `SHA256SUMS`. An
existing output directory is never overwritten: the script stops before it
builds anything, so move or delete the directory first. Other options:
`--build-name`, `--build-number`, `--no-dmg`, `--offline`, and `--` followed
by arguments for `flutter build macos` (for example
`--dart-define=FUZEVPN_BROWSER_CLIENT_ID=<id>`). Pass the version and build
number before `--`. An offline build rejects `--pub` and `--version-check`
after `--` so Flutter cannot re-enable network checks. The build requires a
new Release application. Use the
Flutter command below directly for `--config-only`. For later signing, use
`--unsigned --no-dmg`, leave `FUZE_VCPKG_TOOL` unset and keep the output
directory together. Setting `FUZE_VCPKG_TOOL=prebuilt` produces a development
build that cannot be signed later with `tools/sign-macos.sh`.
The project disables Flutter's arm64-only setting in `pubspec.yaml` even
when the developer's global settings enable it. Run
`bash tools/tests/flutter-features-test.sh` after bootstrap to check this
with the pinned Flutter SDK.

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

The packet tunnel and its tests link the libraries staged for the Xcode
configuration. A distribution build uses a separate temporary directory for
its libraries, headers and notices. This keeps them together if another
terminal builds a single architecture or cleans the shared outputs. Cache
reuse verifies the SHA-256 digests of the exported files and checks each
archive's architectures.

`tools/build-native.sh --clean` removes only the checkout's
`build/macos-native` directory when its ownership marker identifies both this
checkout and this output directory. Each checkout needs a separate
`FUZE_NATIVE_DIR`. Move old outputs with a missing or obsolete marker aside
before rebuilding.

`tools/build-engine.sh` checks that `go.sum` contains both the module archive
and `go.mod` hashes of every direct and indirect requirement. Offline builds
disable both the Go proxy and the remote checksum database while retaining
the lockfile and module-cache checks.

Setting `FUZE_OPENVPN = NO` in `macos/Configs/Signing.local.xcconfig` builds
the extension without OpenVPN 3 Core and its dependencies. `tools/build-macos.sh`
refuses it for a Developer ID build, and `tools/check-bundle.sh --signed` refuses
a signed application built that way.

### The Xcode project is generated

`macos/Runner.xcodeproj/project.pbxproj` is written by
`tools/xcode/generate_project.py`, which discovers the Swift, C and
Objective-C++ sources under `macos/Runner`, `macos/Shared`,
`macos/PacketTunnel`, `macos/RunnerTests` and `macos/TunnelTests`. After
adding, moving or deleting a source file, run:

```sh
python3 tools/xcode/generate_project.py
python3 tools/xcode/generate_project.py --check
```

Do not edit the project in Xcode's target editor; put build settings in the
`.xcconfig` files under `macos/Configs`, `macos/Runner/Configs` and
`macos/PacketTunnel/Configs`.

## Running the network extension

An unsigned build compiles and starts, but macOS refuses to activate its
system extension, so no tunnel can start. It has no Keychain access either
(`errSecMissingEntitlement`): signing in, the settings and the identities of
the VPN cannot be saved, and only the look of the window, the menus and the
menu bar extra can be checked with it. To test anything else, tunnels
included:

1. Create `macos/Configs/Signing.local.xcconfig` from
   `Signing.local.xcconfig.example` (it is ignored by Git). For daily work
   set `FUZE_SIGNING = development` with an **Apple Development** identity
   and development provisioning profiles that include the Network Extension
   (Packet Tunnel) and System Extension capabilities, for `com.fuzevpn.app`
   and `com.fuzevpn.app.tunnel` under your team. Development profiles grant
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
session. Give each test build a new build number so that its extension is
installed: `flutter build macos --debug --build-number <n>` for a development
build, or `tools/build-macos.sh --signed --build-number <n>` for a Developer ID
one, after deleting the `dist/macos/<version>` of the previous one.
`systemextensionsctl list` shows the active and waiting versions.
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
(`test/flutter_test_config.dart`). The macOS-mode tests set
`PlatformFeatures.debugOverride` themselves, so the whole suite runs on Windows
as well as on macOS. On another host, the tests of internationalized names in
`test/split_tunnel_test.dart` fail: `lib/core/system_idna.dart` needs the ICU
library of one of these two systems. Each suite uses its own temporary
diagnostic log, including when tests switch platform modes. The macOS CI
also checks that the tests leave a file under a temporary home untouched.
Use a temporary profile on your Mac to isolate the rest of the test storage.

```sh
profile="$(mktemp -d)"
mkdir -p "$profile/temp"
PUB_CACHE="${PUB_CACHE:-$HOME/.pub-cache}" HOME="$profile" \
  LOCALAPPDATA="$profile" TMPDIR="$profile/temp/" flutter test --no-pub
```

`test/dependency_lock_test.dart` checks the pins, the Go module requirements,
the workflows (actions pinned by commit, the Flutter clone, the checks of the
native dependencies and of the modified copies of upstream code) and, once
built, the native dependency versions (`FUZEVPN_REQUIRE_NATIVE_DEPENDENCIES`
names the triplet that must exist).

Run the Go checks from the project root using the pinned toolchain.

```sh
(
  set -e
  export GOMODCACHE="$PWD/.toolchain/go-modules" GOFLAGS=-mod=readonly
  cd macos/engine
  go mod download
  go mod verify
  go vet ./...
  go test -race -count=1 ./...
  for arch in arm64 amd64; do GOOS=darwin GOARCH=$arch CGO_ENABLED=0 go vet ./...; done
  cd ../..
  tools/build-engine.sh --offline --test-only
)
```

Both passes run with the race detector. The plain `go test` uses the
unpatched Xray-core module. The second pass stages the patched module from
the same cache, checks the named Stealth tests in
`build/engine-tests-<arch>.jsonl` and confirms that the relay test fails
without the version stamp. When building the library, the script also
executes the host slice, if present, to check its reported Xray version.
In CI the application job runs this check on Apple silicon. When the Intel
job runs, it uses `ARCHS=x86_64 tools/build-engine.sh --offline --test` for
the second pass to build and execute the Intel slice on that host.

Build, signing and notarization scripts, with stand-ins for Apple's tools, so
without a certificate, on macOS or Linux:

```sh
bash tools/tests/release-scripts-test.sh
```

It checks what the scripts ask of `codesign`, `notarytool` and the others, and
when they stop. What Apple's tools and macOS then accept is checked on a Mac
([porting status](porting-status.md#to-validate-on-a-mac)).

Without a Mac, the Flutter checks above (the tests on Windows only), the
`CGO_ENABLED=0` `go vet` loop for both darwin architectures and
`python3 tools/xcode/generate_project.py --check` still run; the CI of a pull
request runs the rest.

Native unit tests, in two targets of the `Runner` scheme:

- `macos/RunnerTests`, hosted in the application, covers the messages and
  policies of `macos/Shared/TunnelIPC.swift` (wire format, routing mode,
  restore, recovery and stop policies) and the code of the application in
  `macos/Runner`: the activation and removal of the system extension, the
  session plan, the on-demand rule, the stops made outside the application and
  the end of a session, the VPN identities of several accounts, the reader of
  the native trace, the kill switch check of the diagnostic, the window and
  the menu bar;
- `macos/TunnelTests` has no host application. It compiles every source of
  `macos/PacketTunnel` except `main.swift` into the test bundle, with the
  settings of the extension and its native engines. A Swift test therefore
  calls the extension's internal code without an import, and an Objective-C++
  test includes its C++ headers. It covers the routes of each phase, the
  packet drain of the standby, the split tunnel policy, the server
  authorization, the restore record and the session ledger, the cancellation
  of a connect, the API relay, the names resolved outside the tunnel, the
  changes of the physical network, the health of a WireGuard peer, the native
  trace and the session checks of the diagnostic, the OpenVPN activation
  contract, the server checks of the OpenVPN profile, and the cancellation and
  the stop of an OpenVPN attempt that no server answers (UDP port 1194 of
  127.0.0.1, which must be free). What needs a running extension (network
  settings, packets, sockets outside the tunnel) is tested on a signed build.

```sh
flutter build macos --config-only --debug --no-pub
xcodebuild test -workspace macos/Runner.xcworkspace -scheme Runner \
  -configuration Debug -destination 'platform=macOS' \
  -parallel-testing-enabled NO CODE_SIGNING_ALLOWED=NO
```

The host application enforces a single instance, so the tests run in one
process (`-parallel-testing-enabled NO`); quit any running FuzeVPN first. Add
`-only-testing:TunnelTests` or `-only-testing:RunnerTests` to run one target.

`tools/test-openvpn-core.sh`, after the native build, runs TLS handshakes of
the vendored OpenVPN 3 Core: it must refuse a server certificate without the
TLS server role or for another name. It also checks that packets which fail the
decrypt of the epoch data format are dropped.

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
| Build scripts, pins and Xcode project | `ubuntu-latest` | `bash -n` of every script, the pins JSON and `tools/engine-notices/review.json`, a syntax check of the Python tools as Python 3.9, `build-tools-test.py`, `engine-notices-test.py`, `check-engine-test.py` and `release-scripts-test.sh` of `tools/tests`, the vendored OpenVPN 3 Core against its upstream commit and patches (`verify.ps1`), `generate_project.py --check` |
| Flutter, analysis and translations | `macos-15` | pinned Flutter, the `tray_manager` fork against its upstream archive, `tools/tests/flutter-features-test.sh`, `flutter analyze`, catalog check, reviewed-translation import check (PowerShell 7), Flutter tests |
| Go engine | `macos-15` (arm64), `macos-15-intel` (amd64) | pinned Go, `go mod verify`, `go vet`, `go test -race`, `go vet` without cgo for both darwin architectures, `tools/tests/engine-sources-test.py`, patched Xray-core with `-race` offline and native library version check on Intel |
| Unsigned universal application and Swift tests | `macos-15` | pinned Xcode, `build-tools-test.py XcodeTests`, native engines, native dependency lock test for both architectures, `tools/test-openvpn-core.sh`, `tools/build-macos.sh --unsigned`, RunnerTests and TunnelTests, unsigned DMG artifact (not for pull requests from forks) |

The lightweight Linux workflow `.github/workflows/network-docs.yml` also
runs for changes confined to the network protection guide. Run
`python3 -I -B tools/tests/network-guide-test.py` to compare its marked
stage names with the native channel fixture. The Flutter contract test
compares that fixture with the Swift code.

Standard GitHub-hosted runners are free for a public repository.
[CI costs](ci-costs.md) explains how to run the checks by hand and what would
change if the repository became private again.

`.github/workflows/codeql.yml` analyses the workflows, the first-party C code
and the Go engine, and once a week the Swift code too.
`.github/workflows/vulnerabilities.yml` runs `govulncheck` on the engine every
week and on changes to Go pins, the Xray patch or its selection. A finding
means the engine reaches a function covered by an advisory. This workflow
runs separately from Source checks.

Both workflows keep a pass on the upstream module so its version is visible
to the checker. A second pass runs in `macos/engine` with the patched build
tag and a temporary module file pointing at the verified Xray copy. The
checkout's module files stay unchanged. With the module cache prepared,
check source selection without building the engine:

```sh
bash tools/build-engine.sh --offline --with-patched-sources \
  /usr/bin/python3 -I -B "$PWD/tools/tests/engine-sources-test.py"
```

The test uses `go list` to verify the selected files and replacement. It also
checks that removing either the tag or the replacement breaks the check.

Every action is pinned to a full commit SHA with its version in a comment, and
Dependabot proposes action updates after a seven-day cooldown; Dart packages
and Go modules receive security updates only (`.github/dependabot.yml`).

Public CI cannot test a tunnel: an unsigned build cannot activate the system
extension and hosted runners have no user to approve it. Tunnel tests run on a
signed build on a test Mac, as described in [signed releases](releasing.md).

## Updating pinned toolchains

Change a pin only with its publisher's digest, in a dedicated change that
explains the update:

- **Flutter**: `flutter.*` (tag, commit, engine, Dart version), the inline
  clones in `.github/workflows/*.yml`, the pubspec SDK constraints, then
  record the new darwin artifacts as above and refresh the universal ones.
  Update the Flutter and Dart versions and the Flutter SDK range in
  `third_party/openvpn3-core/FUZEVPN-PINNED-VERSION.txt`.
- **Go**: `go.version` and both `go.darwin.*` archives (SHA-256 from
  <https://go.dev/dl/>), the `go` directive of `macos/engine/go.mod`, and the
  Go version in the amneziawg-go and Go runtime rows of
  `THIRD_PARTY_NOTICES.md` (the engine build checks both rows). The notices
  of the standard library are checked like those of the modules (`std` in
  `tools/engine-notices/review.json`).
- **Xcode**: `xcode.version`, `xcode.build` and `xcode.path` (the image of the
  `macos-15` runner must provide it), and the Xcode version in
  `third_party/openvpn3-core/FUZEVPN-PINNED-VERSION.txt` and
  `THIRD_PARTY_NOTICES.md`. A new Xcode may need a newer macOS: correct the
  prerequisites here, in both READMEs and in `docs/releasing.md`
  ([Apple's table](https://developer.apple.com/support/xcode/)).
- **Go modules and Xray-core**: `macos/engine/go.mod` and `go.sum`,
  `go_modules` and `xray` in the pins, the patched-file digests checked by
  `tools/build-engine.sh`, the amneziawg-go and Xray-core rows and the
  Xray-core source link of `THIRD_PARTY_NOTICES.md` (the engine build checks
  them), and `docs/architecture.md`. The engine build then checks the notices
  of every linked package (`tools/engine-notices.py`). It stops on a module
  without a licence file at its root; on a module under the GNU GPL or AGPL;
  on an LGPL module that is not version 3, that `LICENSING.md` does not name,
  or that `THIRD_PARTY_NOTICES.md` does not name with its version; on a
  comment, Go raw string or embedded file that names a GNU licence (an LGPL
  version 3 module may name the LGPL and the GPL it supplements, and a
  dual-licensed module its GNU licences together with the licence it is used
  under, whose file must sit in the directory of its GNU licence texts); on a
  copyright holder of a linked file that neither the Go licence nor a licence
  file of its module names (comments, Go raw strings and embedded text files
  are read as written and as they read in a page: HTML entities decoded, tags
  and Markdown link targets removed; a template, a bracket of lower-case or
  placeholder words such as `[yyyy] [name of copyright owner]`, names nobody,
  but a name after it is read, as in `<year> Name`, and a bracket of year
  words or years, such as `<year>`, `{{.CurrentYear}}` or `[2019-present]`,
  reads as a year; a notice with no name after its year or sign, on its line
  or on the next line that holds more than templates, gives the holder
  `(no holder after the year)` unless templates follow its year or sign and
  the year, if any, is a template (with the templates on the next line, no
  year of its line may be real), and so does a bare `Copyright` or
  `Copyright:` that starts a line, with nothing on the next line, unless a
  comment closes on that line); on a comment, raw string or embedded file with
  a line that says it adapts, ports, copies or is based on code ("From <link>"
  and a line that ends in "from:" too) and, within three lines of that line in
  the same comment or text, a link to another project: a URL, a path such as
  `github.com/owner/repo` whose host is in lower case or a forge's (so that Go
  selectors such as `io.Reader/io.Writer` are not links), or a git remote. The
  module's own path is not another project, nor, for a `github.com` module
  path, its `owner/repo` (a module with a vanity path that links to its own
  repository needs an entry), nor are the Go project's sites and repositories,
  whose licence is printed, licence texts and licence files (on a forge, in a
  file view); a link to `ietf.org` or `rfc-editor.org` counts only when it
  says that code was copied: RFCs published under the IETF Trust Legal
  Provisions, from late 2008, license their Code Components under BSD terms.
  It also stops on an embedded file that is not text, and on third-party C
  code. Read such a file and check its licence, and for adapted code the
  licence of the project it comes from at the commit it names. Then record it
  in `tools/engine-notices/review.json` for that module and file
  (`source_notices`, with the licence text in that directory when the comment
  only refers to it; `ported_code`, with the files, the links of the comments
  in `sources` and the licence of the other project, when that licence must be
  shipped; `provenance`, with the files, the links and the reason, when it
  need not, such as a paper, a specification or an algorithm rewritten;
  `embedded_data` for a data file, with its origin; `gnu_mentions` for a GNU
  licence that does not apply; `dual_licensed`, with the licence file that
  grants the other licence; `cgo_packages` once the C files and the files they
  include are read). Each link the build reports needs an entry whose
  `sources` lists it, so a second adaptation in a file already recorded stops
  the build too. A source names one page, whatever its `#fragment`; one that
  ends in `/*` covers every page under it and must name a project
  (`owner/repo` on a forge, also after a forge host on pkg.go.dev or
  godoc.org; otherwise at least two path segments), which suits the project of
  a `ported_code` entry or a registry such as IANA's, but not a `provenance`
  entry for a project whose licence asks for a notice. Add `source_notices`
  and `ported_code` entries to "Notices in Go source files" of
  `THIRD_PARTY_NOTICES.md`. Code that Go or a module adapts from another
  project without a link within three lines of the line that says so, in the
  same comment, goes in `ported_code` or `provenance` too, with its links if
  any: the build does not find it, so for a new Go version or module read the
  comments that say "ported from", "translated from", "based on" and the like,
  and the README and history of a new module. With both architectures the tool
  warns about review entries, file patterns and sources that no longer match a
  linked file: remove or update them. The build also stops on linked .syso,
  Fortran and SWIG files, which the tool does not read: they need a change to
  `tools/engine-notices.py`, not a review entry.
- **OpenVPN dependencies**: the vcpkg baseline and the overlays in
  `third_party/openvpn3-core`, `openvpn_dependencies` in the pins, and the
  versions in `third_party/openvpn3-core/FUZEVPN-PINNED-VERSION.txt` and
  `THIRD_PARTY_NOTICES.md`. Then run
  `third_party/openvpn3-core/fuzevpn-patches/verify.ps1` (PowerShell) and
  `tools/test-openvpn-core.sh`, which CI runs too.

Then `git grep` the old version numbers and update every remaining mention
(the READMEs, `docs/development.md`, `docs/architecture.md`,
`docs/porting-status.md`, `tools/bootstrap-macos.sh`).
