# Contributing

Start with [README.md](README.md) and [the development guide](docs/development.md).
Use a fork and a focused pull request against the default branch. Describe the
user-visible problem, the change and the checks you ran. Use synthetic fixtures
for account, device, tunnel and API tests.

For source changes, run:

```sh
flutter pub get --enforce-lockfile
flutter analyze --no-pub
dart run tool/l10n/generate_catalogs.dart --check
flutter test --no-pub
```

Redirect the test profile as described in the development guide before testing
on a workstation. The Dart code is shared with the Windows client: a change in
`lib/` must keep the Windows behaviour, and a macOS difference belongs in
`lib/core/platform_features.dart` with a test that sets
`PlatformFeatures.debugOverride`.

For native changes, also run the relevant checks and state which Mac
architecture and macOS version you tested:

- Go engine: `go vet ./...` and `go test -race ./...` in `macos/engine`, and
  `tools/build-engine.sh --test-only` (the tests against the patched
  Xray-core, as the engine is linked);
- Swift and Objective-C++: the RunnerTests (application) and TunnelTests
  (network extension) through `xcodebuild test`, and an unsigned build with
  `tools/build-macos.sh --unsigned`;
- after adding, moving or deleting a source file under `macos/`, regenerate
  the project with `python3 tools/xcode/generate_project.py`;
- shell scripts: `bash -n`, and keep them compatible with the Bash 3.2 that
  ships with macOS; for the build, signing and notarization scripts,
  `bash tools/tests/release-scripts-test.sh`.

A change to a security boundary (server authorization in the network
extension, network protection, the restore record, the API relay, Keychain
storage, signing or notarization) needs a test that executes the code, not
only a search of its source text. `macos/TunnelTests` compiles the sources of
the network extension, so its decisions can be tested without a signed build:
put them in functions that do not need a running tunnel. Describe the manual
test on a signed build for what only runs in the extension.

CI checks and tests the scripts, checks the Xcode project, the modified copies
of upstream code, Dart analysis, catalogs and Flutter tests; tests the Go
engine on Apple silicon and Intel runners; builds the unsigned universal
application with its network extension and runs the native unit tests; and runs
CodeQL on the workflows, C and Go code, and weekly on the Swift code. Public CI
does not sign the application or establish a VPN connection.

Keep existing third-party notices and generated-file conventions. Update JSON
translation catalogs before regenerating Dart constants. If a contribution
imports new third-party code, include its origin, version and compatible
licence, and make sure its notice reaches the `Licenses` folder of the DMG
(`sources()` in `tools/release-material.py`). Do not change dependency pins
(`tools/dependency-pins.json`, `go.mod`, `pubspec.lock`, workflow action
SHAs) without explaining and testing the update.

By contributing your original code, you make it available under MPL-2.0.
Changes to third-party files remain subject to their existing licences.
Do not submit credentials, account exports, real tunnel configurations,
signing certificates, provisioning profiles, notarization keys,
`Signing.local.xcconfig`, user logs or private API responses. The certificates
and private keys under `test/fixtures/` are public, synthetic TLS test
fixtures; they must never be used for production.

Report security vulnerabilities privately through the process in
[SECURITY.md](SECURITY.md), rather than including exploit details in a public issue.
