# Architecture

FuzeVPN for macOS is the Windows client's Flutter interface on top of a native
macOS shell and a packet tunnel network extension. The Dart code (`lib/`) is
shared with Windows: `lib/core/platform_features.dart` is the only place that
reads the running system for a feature decision, and the Windows behaviour is
the reference everywhere else.

```
FuzeVPN.app (user, sandboxed)                      root, sandboxed
+--------------------------------------+          +-----------------------------------+
| Flutter interface (lib/)             |          | com.fuzevpn.mac.tunnel            |
|   method channels                    |          |   .systemextension                |
| Runner (macos/Runner, Swift)         |  start   | FuzeTunnel.PacketTunnelProvider   |
|   VPN/       TunnelController,       | -------> |   Core/      session, routes,     |
|              channels, identities    | options  |              relay, restore       |
|   Platform/  window, menu bar,       |          |   WireGuard/ WireGuard, AmneziaWG,|
|              Keychain, diagnostics   | provider |              Stealth controller   |
| macos/Shared/TunnelIPC.swift <------ | messages |   OpenVPN/   OpenVPN 3 Core       |
+--------------------------------------+ -------> |   libfuzeengine.a (Go)            |
                                                   |   OpenSSL, Asio, LZ4, fmt         |
                                                   +-----------------------------------+
```

## Bundles and identifiers

| Item | Value |
| --- | --- |
| Application | `FuzeVPN.app`, bundle identifier `com.fuzevpn.mac`, macOS 13.0 or later, universal (arm64 and x86_64) |
| Network extension | `Contents/Library/SystemExtensions/com.fuzevpn.mac.tunnel.systemextension`, bundle identifier `com.fuzevpn.mac.tunnel`, Swift module `FuzeTunnel`, principal class `FuzeTunnel.PacketTunnelProvider` |
| Application group | `<Team ID>.com.fuzevpn.mac`, used only for the extension's Mach service name; no shared container |
| Keychain (application only) | data-protection keychain, `AfterFirstUnlockThisDeviceOnly`, never synchronized: `com.fuzevpn.mac.secure-store` (Dart secure store), `com.fuzevpn.mac.identity` (engine identities) |
| Unified logging | subsystems `com.fuzevpn.mac` (application) and `com.fuzevpn.mac.tunnel` (extension); no secret or address is ever logged |
| VPN configuration | one `NETunnelProviderManager` named **FuzeVPN** |

Both bundles use the hardened runtime and the App Sandbox. The application
holds `com.apple.developer.system-extension.install` and both hold the
`packet-tunnel-provider-systemextension` Network Extension value.

## Flutter channels

The native side keeps every method name, argument key, result shape and error
code of the Windows channels; only the VPN channel names lose their `windows_`
prefix (`PlatformFeatures.nativeChannel`).

| Channel | Native side |
| --- | --- |
| `com.fuzevpn/wireguard` | WireGuard, AmneziaWG and Stealth, network protection, split tunnel, API address resolution |
| `com.fuzevpn/openvpn` | OpenVPN profiles, identity (P-256 key and CSR built by the application) and connections |
| `com.fuzevpn/secure_store` | Keychain-backed secure store |
| `com.fuzevpn/diagnostics` | local checks, native trace and session snapshot |
| `fuzevpn/diagnostics_store` | encrypted pending-diagnostics store (AES-GCM, key in the Keychain) |
| `fuzevpn/window` | window, menu bar, launch at login, notifications, network and wake events, `uninstallNetworkExtension` (macOS only) |
| `fuzevpn/update` | answers `getEnvironment` with `supported: false` and every other method with `update_unsupported` |

The Windows TLS trust channel does not exist on macOS: `dart:io` evaluates the
API certificate with the macOS Security framework.

## One provider session

The application never applies network settings itself. `TunnelController`
starts the provider session with a first request in the start options
(`fuzevpn.request`) and sends every later request as a provider message. The
envelope is defined once in `macos/Shared/TunnelIPC.swift`, which both targets
compile:

- request `{"v":1,"id":…,"method":"wireguard.connect","args":{…},"secret":{…}}`;
- reply `{"v":1,"id":…,"ok":true,"result":…}` or
  `{"v":1,"id":…,"ok":false,"error":{"code":…,"message":…,"details":…}}`;
- at most 64 KiB in each direction; another protocol version is rejected.

`args` carries the Dart arguments unchanged. `secret` carries the private keys
that the application adds from the Keychain; Dart never sees them and the
extension wipes them after use. Methods are `wireguard.<dart method>`,
`openvpn.<dart method>` and `session.status`, `session.snapshot`,
`session.trace`, `session.standby`.

The session is long-lived and has three phases:

| Phase | Windows equivalent | Network settings |
| --- | --- | --- |
| `standby` | network protection "prepared" | blocking settings, no engine; packets are dropped |
| `connecting` | connection attempt | blocking settings while the engine starts |
| `tunnel` | connected | the final tunnel settings |

Prepare, connect, reconnect, suspend, disconnect and import requests run on
one serial queue; status, statistics, cancellation and API address resolution
answer on a concurrent queue. A start failure reaches the application through
`fetchLastDisconnectError` as an `NSError` of domain `com.fuzevpn.tunnel`
whose user info carries the string code.

## Engines

| Engine | Protocols | Build |
| --- | --- | --- |
| `libfuzeengine.a` (Go c-archive, `macos/engine`) | WireGuard and AmneziaWG with amneziawg-go 3.1 (plain WireGuard uses no obfuscation parameters), Stealth with Xray-core 26.11.9 and `xray-macos.patch`, the AmneziaWG tunnel check and the DNS questions the extension asks through the tunnel | `tools/build-engine.sh`, Go 1.27.4, `-trimpath`, universal through `lipo` |
| OpenVPN 3 Core (`third_party/openvpn3-core`, FuzeVPN patches) | OpenVPN | Objective-C++ bridge `FZOpenVPNClient`, OpenSSL 3.5.10, Asio, LZ4, fmt; `tools/build-openvpn-deps.sh` |

`tools/build-native.sh` builds both into `build/macos-native/{lib,include}`;
the "Build native engines" phase of the PacketTunnel target calls it. Setting
`FUZE_OPENVPN = NO` in `macos/Configs/Signing.local.xcconfig` builds the
extension without OpenVPN; the OpenVPN channel then fails with
`openvpn_connection_failed` (stage `not_built`).

Traffic from the provider process (WireGuard and AmneziaWG UDP, OpenVPN, the
Stealth relay connections) bypasses the tunnel by design of the Network
Extension framework. The extension resolves endpoint names with its own DNS
client against the resolvers of the physical network service.

No provider socket can enter its own tunnel, not even one bound to the utun.
The DNS questions the extension asks inside the tunnel (handshake prompting,
the AmneziaWG tunnel check, split-tunnel domains) are therefore packets, not
sockets: the Go engine hands each question to its device as if the system
had sent it, from the tunnel address, and takes the reply out before it
reaches the utun (`fuze_tunnel_solicit` for handshake prompting,
`fuze_tunnel_dns_exchange` for the listed split-tunnel names; the AmneziaWG
check runs inside the engine). For OpenVPN, the packet bridge does the same
with packets the engine builds and matches (`fuze_dns_packet_build`,
`fuze_dns_packet_reply`).

The packets of a tunnel with split-tunnel domains pass through a gate of the
Go engine (`fuze_split_*`), inside the engine for WireGuard and Stealth, from
the packet bridge for OpenVPN. It reads the answers of the VPN resolvers. In
include mode it replaces the addresses of a listed domain and its subdomains by
substitutes of a pool that the first tunnel settings route into the tunnel,
hides the aliases, and translates the packets both ways (`splitmap.go`). In exclude mode it keeps the
answer until the provider has applied the routes of its addresses
(`splithold.go`, `SplitDomainRoutes.follow`). See
[split tunnelling](network-protection.md#split-tunnelling).

Outer sockets pinned to the physical interface (OpenVPN, direct DNS, the
Stealth relay's entry connections) follow the interface that the extension's
`NWPathMonitor` reports. It reports every change of that interface or of its
availability after the first path, including the return of an interface after
a period without one. After a reported change or a wake, the Stealth relay
pins its next entry connections to the new interface (none when no physical
interface is known) and closes the open ones; the keepalives of the WireGuard
rebind that follows, or the next datagram, make it redial its entry. A raw
session ends with its connection and the next datagram opens another; with
XHTTP, the HTTP/2 transport drops the closed connection and redials on its
next request. The relay never stops by itself: an unreachable entry shows as
missing WireGuard traffic, as for plain WireGuard.

## Protocol selection, preparation and Stealth

Protocol selection, the Automatic order, profile preparation, device slots,
AmneziaWG profile hand-over and the Stealth entry order are implemented in
Dart and behave exactly as on Windows. The extension repeats every server
authorization check of the Windows service on each connect-class request.

## Identities and secrets

The application generates and keeps every identity in the data-protection
Keychain: the WireGuard key, the AmneziaWG key and saved profile, and the
OpenVPN P-256 key with its CSR (`CN=FuzeVPN macOS`, ECDSA with SHA-256) and
identity record. Keys reach the extension only inside the `secret` of a
connect, reconnect or import request.

The only private key stored by the extension is the **restore record**: the
last successful connect request, kept while the kill switch is on so that a
session restarted without the application after a crash, a restart, a
shutdown, a logout or a user switch can reconnect by itself. It is a 0600
file in a 0700 directory of the extension's own, root-only container,
excluded from backups. Beside it, `session-end.json` records how the last
session ended (no secret), from which the extension decides whether a start
without the application restores the session or is refused: a stop made
outside the application in the same boot session, a disabled or removed
configuration and the application's own Disconnect (a release mark saved in
the configuration) all release the protection. The record is deleted on a
release, an identity reset, a profile deletion and an owner change. See
[network protection](network-protection.md#on-demand-restore).

## System extension lifecycle

At launch, and before the first prepare or connect, the application submits
`OSSystemExtensionRequest.activationRequest`; a newer bundled version replaces
the active one. Activation requires the application to run from
`/Applications` and the user's approval in System Settings. The new error
codes are:

| Code | Meaning |
| --- | --- |
| `extension_approval_required` | the extension waits for the user's approval |
| `extension_install_failed` | activation failed (details: stage and system error) |
| `application_location_required` | the application is not in `/Applications` |
| `vpn_permission_denied` | the user refused the VPN configuration |

**Uninstall network extension** (settings, `fuzevpn/window`
`uninstallNetworkExtension`) disables on-demand, stops the session, removes
the configuration and requests the deactivation of the extension. It is
offered only while nothing of the VPN is engaged.

## Window and menu bar

The red close button hides the window to the menu bar; the Dock icon is
hidden while no window is visible. **Quit** (Cmd+Q) asks Dart first
(`closeRequested`), exactly like closing the Windows window. Logout and
shutdown terminate the interface; the tunnel stays with the network extension.
Launch at login uses `SMAppService.mainApp`; a login launch starts hidden.
Notifications use `UNUserNotificationCenter`. A second launch activates the
running instance (LaunchServices and a per-user lock file).

`physicalNetworkId` (automatic network memory) is a SHA-256 digest of the
primary physical service's signature from SystemConfiguration (router address
and hardware address, subnet); it never reads the Wi-Fi name or uses Location
Services, and is null when ambiguous. `networkAvailable` comes from
`NWPathMonitor` and `systemResumed` from the wake notification.

The menu bar icon uses the vendored `tray_manager` fork
(`third_party/tray_manager`, see `FUZEVPN-PATCHES.md`). A click opens its
menu, following the macOS convention, and the icon can be hidden from the
settings.

## Accounts, devices and sign-in

Browser sign-in uses the `fuzevpn-windows` client identifier, as the Linux
client does; set `--dart-define=FUZEVPN_BROWSER_CLIENT_ID=<id>` when the
service registers a macOS client. The device label is
`FuzeVPN <version> — macOS <major>.<minor>`.

## Differences from Windows

| Area | macOS behaviour |
| --- | --- |
| Updates | No in-app updater; the update panel is hidden and no update request is made. Releases are published on GitHub. |
| Diagnostic reports | Collected and exported locally; never uploaded, no diagnostics session is bound to the account. |
| Distribution | One installed application; no portable copy. |
| Multiple users | `ownedByAnotherUser` is always false and releasing another account's runtime is unsupported; the VPN configuration is shared by all users of the Mac. |
| Kill switch | `includeAllNetworks` with an on-demand rule (with split tunnelling: `enforceRoutes` and a blocking standby) instead of Windows Filtering Platform filters; see [network protection](network-protection.md). |
| DNS and WebRTC protections | Route-based; guaranteed only together with the kill switch, and with split tunnelling only while the extension runs (see [known limitations](network-protection.md#known-limitations)). |
| Domain split tunnel | Subdomains are covered as on Windows. Included names are reached through substitute addresses in `240.96.0.0/17`, over IPv4 only; new excluded addresses are routed in spaced batches, because macOS can reset connections when routes change. |
| AmneziaWG tunnel check | One DNS question to a tunnel resolver, through the tunnel; the HTTPS request to the API that Windows also accepts would need a provider socket inside its own tunnel. |
| AmneziaWG with split tunnel | Refused, as on Windows. |
| Keyboard shortcuts | Command instead of Control. |
