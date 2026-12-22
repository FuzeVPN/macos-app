# Build and verify signed releases

A FuzeVPN for macOS release is a universal DMG signed with a Developer ID,
notarized and stapled, with its `SHA256SUMS`. It can be built on a release Mac
with the scripts below, or by `.github/workflows/release.yml` from a version
tag. Both run the same scripts:

```
tools/bootstrap-macos.sh --exact-xcode
tools/build-macos.sh --signed --exact-xcode
tools/notarize-macos.sh dist/macos/<version> --team <Team ID>
```

## Apple prerequisites (once)

1. An Apple Developer Program membership and its Team ID.
2. A **Developer ID Application** certificate with its private key, exported as
   a password-protected `.p12` for CI.
3. Two explicit App IDs:
   - `com.fuzevpn.mac` with the **System Extension** and **Network
     Extensions** capabilities;
   - `com.fuzevpn.mac.tunnel` with **Network Extensions**.

   The application group `<Team ID>.com.fuzevpn.mac` uses the macOS
   team-prefixed form and needs no registration.
4. Two **Developer ID** provisioning profiles, one per App ID, that include the
   Network Extension entitlement `packet-tunnel-provider-systemextension`
   (Developer ID profiles use the `-systemextension` values). Xcode refuses
   the restricted entitlements without them.
5. Notarization credentials, preferably an App Store Connect API key (`.p8`,
   key ID and issuer ID) with the Developer role; alternatively a
   `notarytool` keychain profile:

   ```sh
   xcrun notarytool store-credentials fuzevpn-notary \
     --key AuthKey_<KEY ID>.p8 --key-id <KEY ID> --issuer <ISSUER ID>
   ```

Never commit certificates, keys, profiles or `Signing.local.xcconfig`;
`.gitignore` excludes them.

## Prepare the checkout

Release only from a clean checkout of the commit to publish. Push that commit
to `main` and wait for its Source checks to pass: the push runs every job, the
Intel engine included, and the release workflow does not wait for them.

```sh
git push origin main
sleep 5
run_id="$(gh run list --workflow ci.yml --event push --branch main \
  --commit "$(git rev-parse HEAD)" --limit 1 --json databaseId --jq '.[0].databaseId')"
test -n "$run_id" || { echo "No Source checks run for this commit: start one by hand." >&2; false; }
gh run watch "$run_id" --exit-status
```

If the push changes only documentation, it starts no run: start one
by hand on `main` and check that it ran on this commit
([running the checks by hand](ci-costs.md#running-the-checks-by-hand)). Do the
same if the repository is private again, where a push to `main` skips the
macOS jobs, and add `-f intel_engine=true`:

```sh
gh workflow run ci.yml --ref main -f intel_engine=true
sleep 5
run_id="$(gh run list --workflow ci.yml --event workflow_dispatch --branch main \
  --limit 1 --json databaseId --jq '.[0].databaseId')"
gh run watch "$run_id" --exit-status
test "$(gh run view "$run_id" --json headSha --jq .headSha)" = "$(git rev-parse HEAD)"
```

Then tag it:

```sh
git status --porcelain            # must be empty
version="$(sed -n 's/^version: \([0-9.]*\)+.*/\1/p' pubspec.yaml)"
git tag -a "v$version" -m "FuzeVPN for macOS $version"
```

Every darwin Flutter artifact must be pinned in `tools/dependency-pins.json`
(see [development](development.md#darwin-flutter-artifacts)):
the release bootstrap runs without `--allow-unpinned-flutter-artifacts` and
fails otherwise.

```sh
rm -rf build dist
tools/bootstrap-macos.sh --exact-xcode
source .toolchain/env.sh
```

## Configure signing

Install the certificate in a keychain and the two profiles in
`~/Library/Developer/Xcode/UserData/Provisioning Profiles/`, then create
`macos/Configs/Signing.local.xcconfig` from the example:

```
FUZE_SIGNING = signed
DEVELOPMENT_TEAM = <Team ID>
CODE_SIGN_IDENTITY = Developer ID Application
PROVISIONING_PROFILE_SPECIFIER = <application profile name or UUID>
FUZE_TUNNEL_PROVISIONING_PROFILE = <extension profile name or UUID>
OTHER_CODE_SIGN_FLAGS = --timestamp
```

With `FUZE_SIGNING = signed`, the Release configuration uses
`Runner/Release.entitlements` and `PacketTunnel/PacketTunnel.entitlements`,
and Xcode signs both bundles during `flutter build macos` (manual signing,
hardened runtime, secure timestamp). `tools/build-macos.sh` tells Xcode not
to inject `get-task-allow` (`CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO`, passed
as `FLUTTER_XCODE_CODE_SIGN_INJECT_BASE_ENTITLEMENTS`). When the identity is
in another keychain than the login keychain, add `--keychain <path>` to
`OTHER_CODE_SIGN_FLAGS` and export `FUZE_SIGNING_KEYCHAIN=<path>` for the
signatures made by the scripts.

## Build and sign

```sh
tools/build-macos.sh --signed --exact-xcode
```

The script refuses to run without the signing configuration and builds the
universal application. The Flutter embedding phase signs `App.framework` and
`FlutterMacOS.framework` without a secure timestamp, so the script then signs
again, from the inside out, every framework and library in
`Contents/Frameworks`, the system extension and the application, with the
identity that signed the application, `--timestamp`, `--options runtime` and
the entitlements Xcode produced (any `get-task-allow` removed). It verifies
the result with `tools/check-bundle.sh --signed`:

- `codesign --verify --deep --strict` of the application;
- for the application and the extension: a Developer ID Application
  authority, the hardened runtime flag, a secure timestamp, the expected
  Team ID and an embedded provisioning profile;
- for every nested framework and library: a Developer ID Application
  authority of the same team and a secure timestamp;
- the entitlements: `com.apple.developer.system-extension.install` in the
  application, `packet-tunnel-provider-systemextension` and the application
  group `<Team ID>.com.fuzevpn.mac` in both, an extension
  `NEMachServiceName` of `<Team ID>.com.fuzevpn.mac.tunnel`, and no
  `get-task-allow`;
- the same version and build number in the application and the extension;
- `lipo -archs` gives `arm64 x86_64` and `LC_BUILD_VERSION` gives `minos 13.0`
  for both executables.

It then writes `dist/macos/<version>/FuzeVPN.app`, the signed DMG (with the
`Licenses` folder described in [distribution](distribution.md)) and
`SHA256SUMS`.

## Notarize and staple

```sh
export NOTARY_API_KEY_PATH=/secure/path/AuthKey_<KEY ID>.p8
export NOTARY_API_KEY_ID=<KEY ID> NOTARY_API_ISSUER_ID=<ISSUER ID>
tools/notarize-macos.sh "dist/macos/$version" --team <Team ID>
# or: tools/notarize-macos.sh "dist/macos/$version" --keychain-profile fuzevpn-notary
```

`tools/notarize-macos.sh`:

1. checks the signatures again;
2. submits the application (zipped with `ditto`) with
   `xcrun notarytool submit --wait`, keeps the log in `build/notarization/`,
   fails unless the status is `Accepted`, then staples and validates the
   ticket and requires `source=Notarized Developer ID` from
   `spctl --assess --type execute`;
3. rebuilds and signs the DMG around the stapled application
   (`tools/build-macos.sh --package-only`);
4. notarizes the DMG the same way, staples and validates it, and requires
   `source=Notarized Developer ID` from
   `spctl --assess --type open --context context:primary-signature`;
5. rewrites `SHA256SUMS` from the final bytes.

Read the notarization logs: an `Accepted` submission can still list warnings.

## Test before publication

Public CI cannot start a tunnel. On a test Mac (Apple silicon and Intel, the
oldest and newest supported macOS), install the notarized DMG into
`/Applications` and check at least:

- the first launch: extension approval, VPN configuration prompt, Gatekeeper
  without warnings;
- WireGuard, AmneziaWG, Stealth and OpenVPN (UDP and TCP, with tls-crypt-v2)
  against staging;
- kill switch on: blocked standby, reconnection after `sudo killall -9`
  of the extension process, restart of the Mac, explicit disconnect restoring
  access; kill switch off: nothing blocked after a failed connection;
- split tunnelling in include and exclude mode with ranges, domains and
  subdomains (see [porting status](porting-status.md)),
  **Local network access**, **IPv4 only**;
- the replacement of the previous version's extension, and
  **Uninstall network extension**.

The vendored OpenVPN 3 Core (base 566cd3a5e9edaa835911468dc1e6c4cae2af143e,
release 3.11.8) enforces `remote-cert-tls server` (CVE-2026-106017): every
OpenVPN server certificate must carry a key usage valid for a TLS server and
the `serverAuth` extended key usage. Check the server fleet before publishing.

## Publish

```sh
git push origin "v$version"
```

The tag is pushed before the assets are published and is never moved or
deleted ([LICENSING.md](../LICENSING.md#source-tags-of-published-releases)).
Create the GitHub release for the tag, attach the DMG and `SHA256SUMS`, and
describe the changes and the supported macOS versions. Keep the notarization
logs with the release records.

## Release workflow

`.github/workflows/release.yml` runs for tags `v<major>.<minor>.<patch>` when
the repository variable `MACOS_SIGNED_RELEASES` is `true`. Its single job runs
on `macos-15` in the protected **release** environment, never caches anything,
and:

1. checks that the tag matches `pubspec.yaml`;
2. selects the pinned Xcode and runs the strict bootstrap;
3. imports the certificate into a temporary keychain, installs both profiles
   and writes `Signing.local.xcconfig`;
4. runs `tools/build-macos.sh --signed` and `tools/notarize-macos.sh`;
5. validates the stapled DMG and the checksums, keeps the notarization logs
   as a workflow artifact, and attaches the DMG and `SHA256SUMS` to a
   **draft** GitHub release. The DMG is not kept as a workflow artifact:
   anyone signed in to GitHub can download the artifacts of a public
   repository, and the draft stays private until it is published;
6. always deletes the keychain, the profiles, the API key and the signing
   configuration.

Secrets of the `release` environment:

| Secret | Contents |
| --- | --- |
| `MACOS_DEVELOPER_ID_APPLICATION_P12` | base64 of the `.p12` (certificate and private key) |
| `MACOS_DEVELOPER_ID_APPLICATION_P12_PASSWORD` | its password |
| `MACOS_PROVISIONING_PROFILE_APP` | base64 of the application's Developer ID profile |
| `MACOS_PROVISIONING_PROFILE_TUNNEL` | base64 of the extension's Developer ID profile |
| `APPLE_TEAM_ID` | Team ID |
| `NOTARY_API_KEY_P8` | base64 of the App Store Connect API key |
| `NOTARY_API_KEY_ID` | its key ID |
| `NOTARY_API_ISSUER_ID` | its issuer ID |

Protect the environment with required reviewers and restrict it to tags.
Publishing the draft release stays a manual step, after the tests above.

## Certificate and profile renewal

Developer ID profiles and certificates expire. Renew them before expiry and
update the secrets. Notarized and stapled releases keep working after the
certificate expires, because their signatures carry a secure timestamp.
