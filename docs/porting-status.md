# macOS port status

This page records where the macOS port of FuzeVPN 1.4.7 stands: what is in
place, how it has been checked so far, what must be validated on a Mac before
a first release, and the decisions that depend on the FuzeVPN API.

## What is in place

| Area | Contents |
| --- | --- |
| Interface | The Flutter interface of the Windows application, unchanged in behaviour, with a macOS mode chosen by `PlatformFeatures` (menu bar extra, launch at login, network extension removal, macOS wording). |
| Application | Swift runner (`macos/Runner`): Flutter channels, `NETunnelProviderManager` session control, system extension activation and replacement, identities in the data-protection Keychain, secure store, pending diagnostics, notifications, single instance, connectivity. |
| Network extension | `NEPacketTunnelProvider` system extension (`macos/PacketTunnel`): standby and kill switch, split tunnelling by prefixes and domains, server authorization, API loopback relay, restore record, local trace. |
| WireGuard, AmneziaWG, Stealth | Go engine (`macos/engine`, `libfuzeengine.a`): amneziawg-go and the patched Xray core, driven on the tunnel's utun descriptor. |
| OpenVPN | OpenVPN 3 Core in the extension (`macos/PacketTunnel/OpenVPN`), with OpenSSL, LZ4, fmt and Asio built by `tools/build-openvpn-deps.sh`. |
| Build and release | Generated Xcode project (`tools/xcode/generate_project.py`), unsigned, development and Developer ID signing modes, notarized DMG, CI and release workflows. |
| Localization | The 18 new macOS strings in all 71 catalogs. |

## How it has been checked

| Check | Result |
| --- | --- |
| `flutter analyze` | No issues. |
| `flutter test` | The whole suite passes on Windows and on a macOS host (CI: 2069 passed, 3 skipped), including the macOS mode tests and the Dart/Swift channel contract test (`test/macos_native_contract_test.dart`), which reads the Swift sources. On macOS the Windows trust-store recovery tests are skipped: dart:io verifies there with the Security framework. |
| Localization generator `--check` | Passes; protected terms are enforced. |
| Go engine | `gofmt`, `go vet` for the host and for darwin arm64 and amd64, and the tests, including the Stealth relay round trip against the patched Xray. |
| Xcode project | `generate_project.py --check` passes and the order of its entries no longer depends on the host. |
| Shell scripts | `bash -n` on every script, plus a review for the bash 3.2 that macOS ships. |
| Native build (CI, macos-15, Xcode 16.4) | `tools/build-native.sh` builds the universal Go engine and the OpenVPN 3 Core dependencies (vcpkg); `tools/build-macos.sh --unsigned` compiles and links the application and the network extension, verifies the bundle layout, both architectures (arm64, x86_64) and the macOS 13.0 deployment target, and produces the unsigned DMG. |
| Swift unit tests | The `RunnerTests` XCTest target passes (9 tests) on the CI. |
| Running on a Mac | **Not done yet.** Nothing has been launched: the system extension, the tunnels and the user interface on macOS are untested. |

## To validate on a Mac

Start with a build, then the network behaviour that only a real system can
confirm.

1. **Build.** Run `tools/bootstrap-macos.sh`, then `tools/build-macos.sh
   --unsigned` (Xcode 16), then the `RunnerTests` XCTest target. The CI
   already does this; a local build checks the developer setup. Then launch
   the unsigned application to check the interface and the menu bar extra.
2. **Development signing.** With `FUZE_SIGNING = development`
   ([development guide](development.md#running-the-network-extension)), check
   these steps:
   - activation;
   - the approval prompt;
   - replacement by a new build number;
   - removal from the settings page.
3. **Network extension behaviour** on macOS 13, 14 and 15:
   - With `includeAllNetworks`, loopback connections from the application to
     the API relay still work, and the provider's own sockets are exempt.
   - Excluded routes are honoured with `includeAllNetworks` (exclusion
     lists, local network).
   - A provider socket bound to the utun (`IP_BOUND_IF`) goes through the
     tunnel. Handshake prompting and the AmneziaWG probe rely on this.
   - On-demand reconnection works after a reboot, before login, and across
     logout.
   - Disconnecting from System Settings with on-demand enabled behaves as
     expected.
   - Long `handleAppMessage` replies are not cut short. A connection can
     take up to 75 s.
4. **Protocols against production servers:**
   - plain WireGuard through amneziawg-go with no obfuscation;
   - AmneziaWG;
   - Stealth;
   - OpenVPN, including the vcpkg build of its dependencies and acceptance
     of the `CN=FuzeVPN macOS` certificate request.

   Also confirm the WireGuard MTU (1420 is assumed).
5. **Release.** First pin the darwin Flutter artifacts
   ([development guide](development.md#darwin-flutter-artifacts-not-pinned-yet)):
   the release workflow refuses unpinned archives. On the CI, the archive
   hashes are recorded, but the `artifacts/engine/darwin-x64*` trees that
   `flutter precache --macos` installs differ from what their listed archives
   produce, so those `flutter_artifacts` entries need correcting before their
   tree digests can be pinned; the Intel values need a run on an Intel Mac.
   Then sign with Developer ID, notarize, staple, and install from the DMG on
   a clean Mac.

## Decisions that depend on the FuzeVPN API

| Topic | Current behaviour |
| --- | --- |
| Browser sign-in client | The Windows client identifier `fuzevpn-windows` is reused. Build with `--dart-define=FUZEVPN_BROWSER_CLIENT_ID=<id>` once a macOS client is registered. |
| Diagnostics upload | Disabled on macOS until `/v1/diagnostics` accepts `platform: macos`. Local diagnostics and exports work. |
| Updates | No in-app updater. The application opens the releases page; `FUZEVPN_RELEASES_URL` defaults to `https://github.com/FuzeVPN/macos-app/releases`, which must be confirmed. A Sparkle-based updater is a possible follow-up. |
| Device name | `FuzeVPN <version> -- macOS <major>.<minor>`, in the Windows format. |
| OpenVPN certificate request | Subject `CN=FuzeVPN macOS`, P-256 key generated in the application. |

## Known differences from Windows

- While traffic is blocked, any local process can reach the FuzeVPN API, and
  only the API, through the loopback relay. Windows limits that exception to
  the interface process.
- With the kill switch and an include-mode split tunnel, protection is
  route-based (`includeAllNetworks` cannot be used in that mode). If the
  extension itself stops, the listed ranges can leak until on-demand
  restarts it.
- The 18 new strings have not been reviewed by native speakers.
- Diagnostic reports keep the v1 schema, so the macOS timeline is stored
  under its `windows` fragment.
- Logging out or shutting down never waits for the VPN: the system
  extension outlives the application.

See also the [network protection limitations](network-protection.md#known-limitations).
