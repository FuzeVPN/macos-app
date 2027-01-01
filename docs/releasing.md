# Build and verify signed releases

A FuzeVPN for macOS release is a universal DMG signed with a Developer ID,
notarized and stapled, with its `SHA256SUMS`. It can be built on a release Mac
with the scripts below, or by `.github/workflows/release.yml` from a version
tag:

```
tools/bootstrap-macos.sh --exact-xcode
tools/build-macos.sh --signed --exact-xcode
tools/notarize-macos.sh dist/macos/<version> --team <Team ID>
```

The workflow uses the same scripts, but builds without the signing key and
signs in another job ([release workflow](#release-workflow)). Make the first
release on a release Mac: Apple can hold the first notarizations of an
application for days ([notarize and staple](#notarize-and-staple)), longer than
a job of the workflow lasts.

## Apple prerequisites (once)

A release Mac runs macOS 15.3 or later, which the pinned Xcode 16.4 needs.

1. An Apple Developer Program membership and its Team ID.
2. A **Developer ID Application** certificate with its private key, exported as
   a password-protected `.p12` for CI.
3. Two explicit App IDs:
   - `com.fuzevpn.app` with the **System Extension** and **Network
     Extensions** capabilities;
   - `com.fuzevpn.app.tunnel` with **Network Extensions**.

   The application group `<Team ID>.com.fuzevpn.app` uses the macOS
   team-prefixed form and needs no registration.

   FuzeVPN for iOS uses the same two App IDs. Turn on the capabilities of both
   platforms before creating any profile: changing an App ID makes its existing
   profiles invalid, those of iOS included. Before the first iOS release, turn
   off its availability on Apple silicon Macs in App Store Connect: a Mac must
   not hold two applications with the same identifier.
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

## GitHub protections (once)

The files of the repository cannot create these settings. An administrator
makes them in **Settings** before the first signed release, and sets the
variable `MACOS_SIGNED_RELEASES` last: a workflow that names an environment
that does not exist creates it without any protection.

1. **Environments → New environment**, name `release`:
   - **Required reviewers**: add the people who approve a release. With a
     single maintainer, add that account and leave **Prevent self-review**
     off, otherwise nobody can approve;
   - clear **Allow administrators to bypass configured protection rules**;
   - **Deployment branches and tags → Selected branches and tags → Add
     deployment branch or tag rule**: type **Tag**, pattern `v*`, and no
     branch rule;
   - **Environment secrets**: the secrets listed in
     [release workflow](#release-workflow), never as repository secrets, which
     any workflow of the repository can read.
2. **Rules → Rulesets → New ruleset → New tag ruleset**, enforcement
   **Active**, empty bypass list, target tags matching `v*`, with **Restrict
   updates** and **Restrict deletions**: a published tag is then never moved
   or deleted. Creating a tag stays possible.
3. **Rules → Rulesets → New ruleset → New branch ruleset**, enforcement
   **Active**, target the default branch, with **Restrict deletions**, **Block
   force pushes** and **Require status checks to pass**. Add the jobs of
   Source checks as they are named in a finished run:
   - `Build scripts, pins and Xcode project`;
   - `Flutter, analysis and translations`;
   - `Go engine (arm64)` and `Go engine (amd64)`;
   - `Unsigned universal application and Swift tests`.

   A required check has two consequences. A commit can no longer be pushed to
   `main` before its checks passed, for example in a pull request, unless its
   author is in the bypass list. And a pull request that only changes the
   guides excluded by `paths-ignore` starts no Source checks run, so its checks
   stay pending until someone in the bypass list merges it.
4. **Secrets and variables → Actions → Variables → New repository variable**:
   `MACOS_SIGNED_RELEASES` with the value `true`.

Check the result; these commands only read:

```sh
gh api repos/{owner}/{repo}/environments/release \
  --jq '{rules: [.protection_rules[].type], policy: .deployment_branch_policy}'
gh api repos/{owner}/{repo}/environments/release/deployment-branch-policies \
  --jq '.branch_policies[] | {type, name}'
gh api repos/{owner}/{repo}/rulesets --jq '.[] | {name, target, enforcement}'
gh variable list
```

The environment must show `required_reviewers` and the single tag policy `v*`,
and both rulesets must be `active`.

## Prepare the checkout

For the first public release, first commit these changes: remove the notice at
the top of `README.md` and `README.fr.md`, which says that nothing is published,
and the same sentence from `SECURITY.md`. Check that the version is the one that
`LICENSING.md` and the supported versions of `SECURITY.md` announce (1.4.7), and
take a build number above 2. The drafts of `v0.9.1` and `v0.9.2` were trials of
the signed release, on 30 December 2026: they lack every correction made since,
so do not publish them.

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

If the push changes only guides excluded by `paths-ignore`, it starts no
Source checks run: start one by hand on `main` and check that it ran on this
commit ([running the checks by hand](ci-costs.md#running-the-checks-by-hand)).
Do the same if the repository is private again, where a push to `main` skips the
macOS jobs, and add `-f intel_engine=true`:

```sh
gh workflow run ci.yml --ref main -f intel_engine=true
sleep 5
run_id="$(gh run list --workflow ci.yml --event workflow_dispatch --branch main \
  --limit 1 --json databaseId --jq '.[0].databaseId')"
gh run watch "$run_id" --exit-status
test "$(gh run view "$run_id" --json headSha --jq .headSha)" = "$(git rev-parse HEAD)"
```

The CodeQL analysis of the Swift code only runs every week and by hand, and has
never completed yet. Start it with `gh workflow run codeql.yml --ref main`, read
its result, and start it again if GitHub had no free Mac.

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

The script refuses to run without the signing configuration, with
`FUZE_OPENVPN = NO`, when `dist/macos/<version>` exists, or when
`third_party/openvpn3-core` differs from the commit: the DMG carries the
committed source of OpenVPN 3 Core, never the files Git ignores there. It then
builds the universal application. The Flutter embedding phase signs
`App.framework` and `FlutterMacOS.framework` without a secure timestamp, so the
script then signs again, from the inside out, every framework and library in
`Contents/Frameworks`, the system extension and the application, with the
certificate that signed the application, `--timestamp`, `--options runtime` and
the entitlements Xcode produced (any `get-task-allow` removed). The build
runs `tools/check-bundle.sh --signed` to verify the result.

- The extension includes OpenVPN (`FuzeOpenVpnEnabled` in its Info.plist).
- The application passes `codesign --verify --deep --strict`.
- Both bundles carry a Developer ID Application signature with the hardened
  runtime, a secure timestamp and the same expected Team ID. Each embedded
  distribution profile must still be valid for its bundle, team and signing
  certificate.
- Every nested framework and library has a Developer ID Application
  signature from the same team and a secure timestamp.
- The signed entitlements match the release file and provisioning profile
  of each target. The check rejects additional restricted entitlements.
  Only the application requests
  `com.apple.developer.system-extension.install`. Both targets request
  `packet-tunnel-provider-systemextension` and share the application group
  `<Team ID>.com.fuzevpn.app`. The extension uses
  `<Team ID>.com.fuzevpn.app.tunnel` for `NEMachServiceName`. Neither target
  has `get-task-allow`.
- The application and the extension have the same version and build number.
- The application and tunnel executables have execute permission. The
  application contains `App.framework` and `FlutterMacOS.framework`. Every
  embedded Mach-O binary has both `arm64` and `x86_64` slices. The executable
  of each target requires macOS 13.0 on both architectures. Dependencies may
  also support older versions. Each slice must resolve its required local
  libraries through the executable, loader or runpaths. Weak loads are
  optional and system libraries can reside in the dyld shared cache.

The build checks the version, build number and Git revision in the new
application. It writes `FuzeVPN.app`, a snapshot of the
[`Licenses` folder](distribution.md), `release-material.json`, the signed
DMG and `SHA256SUMS` to `dist/macos/<version>/`. The manifest records the
checksums of the main executables, notices and OpenVPN source archive.
The ZIP uses the commit time in UTC and includes the commit ID. The export
ignores user and system Git attributes. At build time and on each subsequent
verification, the script checks the full list of archive entries and the bytes
of each file against the committed OpenVPN tree. If Git omits a source file
or changes its contents, check the export rules in `.git/info/attributes`
and the repository's `.gitattributes` files before rebuilding.

The manifest also records how the native build obtained vcpkg. Signing,
packaging a signed build and notarization require `vcpkg_tool` to be
`source`. If an unsigned build used the prebuilt tool or its manifest lacks
the field, rebuild with `FUZE_VCPKG_TOOL` unset. Keep the whole directory
until notarization finishes. Only the DMG and `SHA256SUMS` are published.

## Notarize and staple

```sh
export NOTARY_API_KEY_PATH=/secure/path/AuthKey_<KEY ID>.p8
export NOTARY_API_KEY_ID=<KEY ID> NOTARY_API_ISSUER_ID=<ISSUER ID>
tools/notarize-macos.sh "dist/macos/$version" --team <Team ID>
# or: tools/notarize-macos.sh "dist/macos/$version" --keychain-profile fuzevpn-notary
```

`tools/notarize-macos.sh`:

1. checks the signatures again and verifies the revision and the notices
   against the original build. Move any unrelated DMG out of this directory
   first, including a previous unsigned package;
2. submits the application (zipped with `ditto`) with
   `xcrun notarytool submit`, waits for the result, keeps the log in
   `build/notarization/`, fails unless the status is `Accepted`, then staples
   and validates the ticket and requires `source=Notarized Developer ID` from
   `spctl --assess --type execute`;
3. rebuilds and signs the DMG around the stapled application
   (`tools/build-macos.sh --package-only`);
4. notarizes the DMG the same way, staples and validates it, and requires
   `source=Notarized Developer ID` from
   `spctl --assess --type open --context context:primary-signature`;
5. rewrites `SHA256SUMS` from the final bytes.

Read the notarization logs: an `Accepted` submission can still list warnings.

Notarization usually takes minutes, but Apple holds some submissions for hours
or days, more often the first ones of an application. The script waits 2 hours
for each of the two submissions; give the first release more, with
`--timeout 48h`. When the time is up, or after an interruption, the submission
goes on at Apple: leave `dist/macos/<version>` as it is, check out the
original build commit if necessary, and run the same
command again later with the identifier that the script printed (also listed by
`xcrun notarytool history`):

```sh
tools/notarize-macos.sh "dist/macos/$version" --team <Team ID> --resume <submission ID>
```

The directory now includes `notarization-receipt.json`. It binds the active
submission ID to this build, its manifest and its submitted contents. Use
the latest ID. The script checks the receipt before resuming and after the
wait. It staples a copy of the application, validates the ticket and saves
both checksums before exchanging the two bundles atomically. An interruption
between that exchange and the DMG submission can resume from the application
ID. The script also staples a copy of the DMG and records its new checksum
before replacing the original. A missing receipt or another build requires
a new submission.

## Test before publication

Public CI cannot start a tunnel. On a test Mac (Apple silicon and Intel, the
oldest and newest supported macOS), install the notarized DMG into
`/Applications` and check at least:

- the first launch: extension approval, VPN configuration prompt, Gatekeeper
  without warnings;
- WireGuard, AmneziaWG, Stealth and OpenVPN (UDP port 1194, with tls-crypt-v2)
  against staging;
- kill switch on: the
  [release blockers](porting-status.md#2-release-blockers-of-the-kill-switch),
  blocked standby, restart of the Mac, explicit disconnect restoring access;
  kill switch off: nothing blocked after a failed connection;
- split tunnelling in include and exclude mode with ranges, domains and
  subdomains (see [porting status](porting-status.md#6-split-tunnelling-and-dns)),
  **Local network access**, **IPv4 only**;
- the replacement of the previous version's extension, and
  **Uninstall network extension**.

The vendored OpenVPN 3 Core (base 566cd3a5e9edaa835911468dc1e6c4cae2af143e,
release 3.11.8) enforces `remote-cert-tls server` (CVE-2026-106017): every
OpenVPN server certificate must carry a key usage valid for a TLS server and
the `serverAuth` extended key usage. Check the server fleet before publishing,
and check that a test server whose certificate lacks it, or carries another
name, is refused with `openvpn_certificate_validation_failed`.

Patch 0008 adds the epoch data channel fix of release 3.11.9 (CVE-2026-126707,
CVE-2026-126709) to that base. Check a connection and its traffic against a
test server of OpenVPN 2.7 or later without DCO, whose log shows the epoch data
format in use.

## Publish

```sh
git push origin "v$version"
```

The tag is pushed before the assets are published and is never moved or
deleted ([LICENSING.md](../LICENSING.md#source-tags-of-published-releases)).
Create the GitHub release for the tag, attach the DMG and `SHA256SUMS`, and
describe the changes and the supported macOS versions. Mark a build meant for
testers as a pre-release. Keep the notarization logs with the release records.

## Release workflow

`.github/workflows/release.yml` runs for tags `v<major>.<minor>.<patch>` when
the repository variable `MACOS_SIGNED_RELEASES` is `true`. Its two jobs run on
`macos-15` and never cache anything.

**Build the application** has no secret and no environment. The build code of
the dependencies (vcpkg, OpenSSL, Go modules, Xcode phases) runs only there:

1. checks that the tag matches `pubspec.yaml`;
2. selects the pinned Xcode and runs the strict bootstrap;
3. runs `tools/build-macos.sh --unsigned --no-dmg` and hands the application,
   the frozen notices and the manifest over as a workflow artifact. Like the
   unsigned DMG of Source checks, that build cannot start a tunnel.

**Sign, notarize and staple** runs in the protected **release** environment,
after its approval, and compiles nothing:

1. imports the certificate into a temporary keychain;
2. runs `tools/sign-macos.sh`, which checks both provisioning profiles first.
   A secret that is not a profile, an expired profile, a profile for another
   identifier, without the certificate or without an entitlement stops the job
   before anything is signed, and the message names the secret. The script
   then does what Xcode does in a local build: it names the team in the Mach
   service of the extension, embeds the profiles and signs with the
   entitlements of `macos/Runner/Release.entitlements` and
   `macos/PacketTunnel/PacketTunnel.entitlements`;
3. runs `tools/notarize-macos.sh`, which also makes the DMG;
4. validates the stapled DMG and the checksums, keeps the notarization logs
   as a workflow artifact, and attaches the DMG and `SHA256SUMS` to a
   **draft** GitHub release. The DMG is not kept as a workflow artifact:
   anyone signed in to GitHub can download the artifacts of a public
   repository, and the draft stays private until it is published;
5. always deletes the keychain, the profiles and the API key.

After a wrong secret or a slow notarization, correct the secret if need be and
choose **Re-run failed jobs**: the signing job takes the same build again, for
14 days. It signs again, so it also submits again: when Apple needs longer than
2 hours, make the release on a release Mac instead.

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

The environment needs its reviewers and its restriction to version tags before
the secrets are added ([GitHub protections](#github-protections-once)).
Publishing the draft release stays a manual step, after the tests above.

## Certificate and profile renewal

Developer ID profiles and certificates expire. Renew them before expiry and
update the secrets. Notarized and stapled releases keep working after the
certificate expires, because their signatures carry a secure timestamp.

A profile holds the certificates it was made with: after renewing the
certificate, make both profiles again. The old and the new certificate may stay
in the same keychain although they have the same name: the scripts choose one by
its SHA-1. `tools/build-macos.sh --signed` keeps the certificate that Xcode
used, so set `CODE_SIGN_IDENTITY` in `Signing.local.xcconfig` to the SHA-1 of
the new one while both are valid. The release workflow stops when its `.p12`
holds two valid ones. `security find-identity -v -p codesigning` lists them.
