# Architecture

FuzeVPN for macOS is the Windows client's Flutter interface on top of a native
macOS shell and a packet tunnel network extension. The Dart code (`lib/`) is
shared with Windows: `lib/core/platform_features.dart` is the only place that
reads the running system for a feature decision, and the Windows behaviour is
the reference everywhere else.

```
FuzeVPN.app (user, sandboxed)                      root, sandboxed
+--------------------------------------+          +-----------------------------------+
| Flutter interface (lib/)             |          | com.fuzevpn.app.tunnel            |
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
| Application | `FuzeVPN.app`, bundle identifier `com.fuzevpn.app`, macOS 13.0 or later, universal (arm64 and x86_64) |
| Network extension | `Contents/Library/SystemExtensions/com.fuzevpn.app.tunnel.systemextension`, bundle identifier `com.fuzevpn.app.tunnel`, Swift module `FuzeTunnel`, principal class `FuzeTunnel.PacketTunnelProvider` |
| Application group | `<Team ID>.com.fuzevpn.app`, used only for the extension's Mach service name; no shared container |
| Keychain (application only) | data-protection keychain, `AfterFirstUnlockThisDeviceOnly`, never synchronized: `com.fuzevpn.app.secure-store` (Dart secure store), `com.fuzevpn.app.identity` (engine identities) |
| Unified logging | subsystems `com.fuzevpn.app` (application) and `com.fuzevpn.app.tunnel` (extension); no secret or address is ever logged |
| VPN configuration | one `NETunnelProviderManager` named **FuzeVPN** |

Both bundles use the hardened runtime and the App Sandbox. The application
holds `com.apple.developer.system-extension.install` and both hold the
`packet-tunnel-provider-systemextension` Network Extension value.

## Flutter channels

The shared Dart client uses `PlatformFeatures.nativeChannel` to select the
channel names. The macOS channels extend the common desktop contract with
session ownership, applied routing status and diagnostic session boundaries.

| Channel | Native side |
| --- | --- |
| `com.fuzevpn/wireguard` | WireGuard, AmneziaWG and Stealth, network protection, split tunnel, API address resolution |
| `com.fuzevpn/openvpn` | OpenVPN profiles, identity (P-256 key and CSR built by the application) and connections |
| `com.fuzevpn/secure_store` | Keychain-backed secure store |
| `com.fuzevpn/diagnostics` | local checks, native trace and session snapshot |
| `fuzevpn/diagnostics_store` | encrypted pending-diagnostics store (AES-GCM, key in the Keychain) |
| `fuzevpn/window` | window, menu bar, launch at login, notifications, network and wake events, and on macOS only `networkExtensionError`, `uninstallNetworkExtension`, `windowPresentation`, `openSettings`, `setMenuTitles` and the permission and removal of notifications |
| `fuzevpn/update` | answers `getEnvironment` with `supported: false` and every other method with `update_unsupported` |

The Windows TLS trust channel does not exist on macOS: `dart:io` evaluates the
API certificate with the macOS Security framework.

## Account changes and pending sign-outs

The application serializes account replacements and token rotation. A retry
after a 401 checks that the same account generation is still current, including
after waiting for the local store. A later sign-in invalidates earlier lookups.

The Keychain item `pending_session_revocations` holds up to eight pending
requests. On macOS, if this item is unavailable, the application tries
`pending_session_revocations_recovery` under the same Keychain service.
It merges the items before replay and clears the recovery item only after a
successful write to the main item. A completed conversion records the previous
request ID so that replay can skip a superseded request after a restart.
If both items are unavailable and the server cannot be reached, an unrecorded
request survives only while the application is running. Local sign-out still
requires removal of the local session.

When another account signs in on macOS while the VPN of the first one is still
in place, the service has already opened a session before the application asks
to disconnect first. The application asks the service once to end it, and never
stores its token. If that request fails, or if a sign-in is given up for another
reason before its token is stored, such as an account that could not be read,
the session stays open on the service until it expires.

## One provider session

The application never applies network settings itself. `TunnelController`
starts the provider session with a first request in the start options
(`fuzevpn.request`) and sends every later request as a provider message. The
envelope is defined once in `macos/Shared/TunnelIPC.swift`, which both targets
compile:

- request `{"v":1,"id":…,"method":"wireguard.connect","args":{…},"secret":{…},"epoch":…}`;
- reply `{"v":1,"id":…,"ok":true,"result":…}` or
  `{"v":1,"id":…,"ok":false,"error":{"code":…,"message":…,"details":…}}`;
- at most 64 KiB in each direction; another protocol version is rejected.
  Dart refuses an OpenVPN profile whose certificates, key and ciphers take more
  than 48 KiB of it.

`args` carries the Dart arguments unchanged. `secret` carries the private keys
that the application adds from the Keychain; Dart never sees them (see
[identities and secrets](#identities-and-secrets)). Each new VPN configuration
gets a unique `epoch`. Older configurations may have no epoch. A release,
a change of macOS owner or an identity removal while no session runs, or while
it does not answer, renews the epoch. Before a replay the extension checks the record's epoch and macOS
uid and discards stale records. The release marker also prevents macOS from repeating
a start from before the release. The message names are
`wireguard.<dart method>`, `openvpn.<dart method>` and `session.status`,
`session.snapshot`, `session.trace`, `session.restarting`,
`session.renewStealth`, `session.wireGuardResult` and `session.commitRestore`.

Before preparing, connecting or reconnecting through a running provider,
suspending an engine for migration, renewing Stealth access, invalidating a
key or deleting an OpenVPN profile, the application reads `mutationGeneration`
from `session.status`. It sends that value and its own macOS uid in the request's
`mutation` object (`generation` and `user`). The provider checks the uid
against the live owner and the saved configuration, the generation against
the current connection, and the request's epoch against the saved epoch. It
checks once before interrupting recovery and again when the request reaches
the front of the work queue. A successful prepare or connection changes the
generation even within one provider session. The successful reply carries
this new `mutationGeneration` alongside the result. A late confirmation
through `session.wireGuardResult` carries the same generation. The application
forwards only the result to Dart. The restore record keeps the
user binding and epoch, without the temporary generation. An automatic
restart announcement must match the running session. An automatic start
has no generation yet, so the provider checks the uid in `fuzevpn.user`
and the epoch against the saved configuration. A manual takeover replaces
the system session before sending commands to the new provider. When the
on-demand rule started that provider before the new uid was saved, it refuses
the prepare, and the application replaces the session once more. An
explicit Disconnect remains available across macOS users. Any stop requested
by the user named in the saved configuration can also end a session that kept
the former user.

The session is long-lived and has three phases:

| Phase | Windows equivalent | Network settings |
| --- | --- | --- |
| `standby` | network protection "prepared" | no engine. With the kill switch, blocking settings: everything is dropped, except the exclusions of exclude mode. Without it, only IPv6 is dropped with **IPv4 only**, and nothing otherwise |
| `connecting` | connection attempt | the tunnel settings while the engine starts. WireGuard, AmneziaWG and Stealth apply them before they wait for the server; OpenVPN stays in `standby` until its session with the server is established. With the kill switch and included domains, all the traffic then enters the tunnel until the listed names are resolved |
| `tunnel` | connected | the final tunnel settings |

Prepare, connect, reconnect, suspend, disconnect and import requests run on
one serial queue; status, statistics, cancellation and API address resolution
answer on a concurrent queue. A start failure reaches the application through
`fetchLastDisconnectError` as an `NSError` of domain `com.fuzevpn.tunnel`
whose user info carries the string code.

## Engines

| Engine | Protocols | Build |
| --- | --- | --- |
| `libfuzeengine.a` (Go c-archive, `macos/engine`) | WireGuard and AmneziaWG with amneziawg-go 3.1 (plain WireGuard uses no obfuscation parameters), Stealth with Xray-core 26.11.9 and `xray-macos.patch`, the AmneziaWG tunnel check and the DNS questions the extension asks through the tunnel | `tools/build-engine.sh`, Go 1.27.5, `-trimpath`, universal through `lipo` |
| OpenVPN 3 Core (`third_party/openvpn3-core`, FuzeVPN patches) | OpenVPN | Objective-C++ bridge `FZOpenVPNClient`, OpenSSL 3.5.10, Asio, LZ4, fmt; `tools/build-openvpn-deps.sh` |

`tools/build-native.sh` builds both into `build/macos-native/{lib,include}`;
the "Build native engines" phase of the PacketTunnel target calls it. Setting
`FUZE_OPENVPN = NO` in `macos/Configs/Signing.local.xcconfig` builds the
extension without OpenVPN. The Info.plist of the extension says so
(`FuzeOpenVpnEnabled`): the application then offers no OpenVPN connection, and
one that reaches the extension fails with `openvpn_connection_failed` (stage
`not_built`).

Traffic from the provider process (WireGuard and AmneziaWG UDP, OpenVPN, the
Stealth relay connections) is expected to bypass the tunnel: the Network
Extension framework routes it on the physical network. Without a physical
route to the server (Wi-Fi off, a wake out of range), other clients saw macOS
send the datagrams of their WireGuard device into its own tunnel, where each is
encrypted and sent again without end. The engine therefore drops the datagrams
of its own sockets that it reads from the utun, logs `wg_loop`, and opens these
sockets again pinned to the physical interface that the extension gives it at
the start and at each path change, until the next one. They are not pinned
otherwise: that would cut a server reached through another interface than the
physical one that `NWPathMonitor` puts first (PPPoE, another VPN).

The extension resolves the names of VPN servers and of the API with its own DNS
client, against the resolvers of the physical network service: those typed in
System Settings first, then those the network announced, and public ones
(`1.1.1.1`, `9.9.9.9`, `8.8.8.8`) only when the service has no usable one. On a
physical network without IPv4, it asks the same resolvers for the NAT64 prefix
(RFC 7050) and dials the WireGuard, AmneziaWG and Stealth servers that have an
IPv4 address through it.

No provider socket can be relied on to enter its own tunnel, not even one bound
to the utun. The DNS questions the extension asks inside the tunnel (handshake
prompting, the AmneziaWG tunnel check, split-tunnel domains) are therefore
packets, not sockets: the Go engine hands each question to its device as if the
system had sent it, from the tunnel address, and takes the reply out before it
reaches the utun, as long as the question waits: a reply that comes after its
time limit goes to the system, which has no socket for it and drops it
(`fuze_tunnel_solicit` for handshake prompting,
`fuze_tunnel_dns_exchange` for the listed split-tunnel names; the AmneziaWG
check runs inside the engine). For OpenVPN, the packet bridge does the same
with packets the engine builds and matches (`fuze_dns_packet_build`,
`fuze_dns_packet_reply`).

The packets of a tunnel with split-tunnel domains pass through a gate of the Go
engine (`fuze_split_*`), inside the engine for WireGuard and Stealth, from the
packet bridge for OpenVPN. It reads the answers of the VPN resolvers. In include
mode it replaces the addresses of a listed domain and its subdomains by
substitutes of a pool that the first tunnel settings route into the tunnel,
hides the aliases, and translates the packets both ways (`splitmap.go`). A gate
opened again with the same configuration keeps its substitutes until
`fuze_stop_all`, so that connections still open outlive the tunnel. In exclude
mode it keeps the answer, for one second at most, while the provider applies the
routes of its addresses, and names the oldest routes to remove when there are
too many (`splithold.go`, `SplitDomainRoutes.follow`). See
[split tunnelling](network-protection.md#split-tunnelling).

A panic of the gate on a packet costs that packet only (`split_panic` in the
unified log). Any other panic of the Go engine ends the extension, as a crash of
the C++ code does: the goroutines of amneziawg-go and Xray-core cannot be
recovered from outside, and what they leave locked or half written could not be
trusted afterwards. With the kill switch on, macOS normally starts the extension
again on demand and the restore record is replayed (see
[known limitations](network-protection.md#known-limitations)); without it, the
session ends and the automatic reconnection of the application, if it runs,
opens another one.

Outer sockets pinned to the physical interface (OpenVPN, direct DNS, the
Stealth relay's entry connections) follow the interface that the extension's
`NWPathMonitor` reports. A `ppp` interface is that one only when the monitor
lists no other: it can be the link of the Mac (PPPoE, a modem) or an L2TP VPN.
`PathObserver` reports every change of that interface or of its availability
after the first path, including the return of an interface after a period
without one. It also follows the addresses of the interface and its IPv4 router
in SCDynamicStore, since the monitor may not tell another network on the same
interface: the loss of one, or a first IPv4 address, is a change too, reported
at most every 500 ms; temporary IPv6 addresses, which macOS replaces by itself,
and additional ones are not.

After a reported change or a wake, the WireGuard device retries opening its
sockets until it succeeds. While they are unavailable the engine reports no
handshake. Taking the utun down invalidates the session. A new handshake is
required after the interface comes up, and the engine stops if it stays down
for 15 seconds.

The device's clock stops while the Mac sleeps, so the engine also checks the
session age against the wall clock. At three minutes it discards the session
and starts a new handshake immediately. It reports no handshake until the peer
answers again and restarts the AmneziaWG check if the startup window is still
open. With a younger session it sends a keepalive and requests renewal after
two minutes or on any wake. The device can suppress a request within five
seconds of the preceding initiation. The peer keeps its last health verdict
meanwhile, for up to 15 seconds once a physical network is available. A send
that the system refuses while a physical network is available counts as
unanswered traffic when the engine assesses peer health.

After the same events, the Stealth relay pins its next entry connections to the
new interface (none when no physical interface is known) and closes the open
ones and those being opened; what the WireGuard device sends once its sockets
are open again, or the next datagram, makes it redial its entry. A raw session
ends with its connection and the next datagram opens another; with XHTTP, the
HTTP/2 transport drops the closed connection and redials on its next request. An
entry connection that brings no answer within 4 seconds is closed too, and
another one is opened. The relay never stops by itself: an unreachable entry
shows as missing WireGuard traffic, as for plain WireGuard. Only an IPv6 entry
is judged before the relay starts: without a route to it on the physical
interface, the attempt fails at once (`stealth_transport_failed`) and the next
one follows.

The relay listens on a UDP port of 127.0.0.1, which every process of the Mac
can reach. It serves only the port that the WireGuard device behind it holds:
a datagram from another one opens no session and ends none.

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

Each FuzeVPN account has its own keys on this Mac. The items in use hold those
of the account signed in last. When another account signs in, they are copied
to items that carry the identifier of their account, then replaced by the keys
which the new one left, or by new ones. The saved AmneziaWG profile is not
kept. The WireGuard item, which names the account in use, is replaced last: a
change that a Keychain error or the end of the application interrupts is
finished, or undone, when either account signs in. A new key never replaces
the only copy of another account's.

When forgetting an identity, the application removes the account's backup
before deleting the active item. A failed backup deletion leaves the active
item available for another cleanup attempt and is reported to the caller.
When promoting an OpenVPN renewal, the application saves the renewed key as
active before clearing the pending item. If the two records are identical
after an interruption, a renewal finishes that cleanup before generating
another CSR.

The memory of the extension cannot be cleared of a key completely. The
extension overwrites the byte buffers it makes from a request (key, engine
profile, restore record) once they have been used. Other copies stay until
their memory is used again or the process ends: the message and the text
values decoded from it, which Swift gives no way to overwrite, and those of
the engines. amneziawg-go keeps the key while the tunnel runs, does not clear
it at the end, and writes it into an internal buffer at each reading of the
statistics. The extension runs as root: the other applications cannot read
its memory.

The only private key stored by the extension is the **restore record**: the last
successful connect request, kept while the kill switch is on so that a session
restarted without the application after a crash, a restart, a shutdown, a logout
or a user switch, or whose engine stopped by itself, can reconnect by itself. It
is a 0600 file in a 0700 directory of the extension's own, root-only container,
excluded from backups. Beside it, `session-end.json` records how the last
session ended (no secret), from which the extension decides whether a start
without the application restores the session or is refused: a stop made outside
the application in the same boot session, a disabled or removed configuration
and the application's own Disconnect (a release mark saved in the configuration)
all release the protection. The application marks a start by which it resumes a
session without the user, and the extension refuses it in the same cases. The
record is replaced by the next successful connection, and deleted on a release,
an identity reset, a profile deletion, a connection by another macOS user or
FuzeVPN account, and a preparation or a connection without the kill switch. See
[network protection](network-protection.md#on-demand-restore).

Each provider claims a random session identifier in `session-owner`. It checks
the identifier under an exclusive file lock when accessing the record or
ledger, so late cleanup from a previous instance leaves the new files alone.
When the start of a session could not write the identifier (full disk), the
next connection of the application writes it, unless the file holds that of
another session; until then the record and the ledger stay out of reach, and
nothing is replayed. A start or release also removes any `restore.json.tmp`
left by an interrupted write. A profile deletion succeeds only after the
provider has checked the record's protocol and removed any matching file and
temporary copy. Before an application connection the extension compares the uid
and account. If two reads fail, it discards the unverified record or rejects
the attempt when cleanup fails. An autonomous replay retries a failed read.

An AmneziaWG connection that needs to save its profile, or an OpenVPN
connection that needs to promote its pending key, sends a one-time transaction
identifier with its secret. The extension keeps the candidate in memory for
60 seconds. For AmneziaWG the deadline extends to 30 seconds after the IPC
reply deadline when that is later, with a limit of 145 seconds in memory.
This allows the application to recover a delayed reply, save the profile in
the Keychain and send the matching `session.commitRestore`. Only this commit
publishes the record. A failed write or a lost acknowledgement leaves the
previous record available if its identity is still eligible.

If saving the profile or promoting the key fails, the application checks
the generation in the successful reply before suspending that engine.
With the kill switch, the session stays in blocking standby. Without it,
the application rechecks the same generation and session before stopping
an idle provider. A missing receipt or a replacement session prevents this
cleanup. The application reports the original local error in all cases.

## System extension lifecycle

At launch, unless the user uninstalled the extension, and before the first
prepare or connect, the application submits
`OSSystemExtensionRequest.activationRequest`; a bundled extension with another
version or build number, even an older one, replaces the active one. It asks
again after a session that did not start and gave no reason, because the user
may have turned the extension off in System Settings meanwhile; an extension
that is still enabled is kept. Cancelling a connection
leaves that wait at once, whatever macOS is doing, so that a **Disconnect** can
run. Activation requires the application to run from `/Applications` and the
user's approval in System Settings. A preparation or a connection can therefore
fail with codes that Windows does not have:

| Code | Meaning |
| --- | --- |
| `extension_approval_required` | the extension waits for the user's approval |
| `extension_restart_required` | macOS finishes the activation at the next restart of the Mac |
| `extension_install_failed` | activation failed (details: stage and system error) |
| `extension_blocked_by_policy` | the policy of a managed Mac forbids the extension; only its administrator can change that |
| `application_location_required` | the application is not in `/Applications` |
| `vpn_permission_denied` | the user refused the VPN configuration |

**Uninstall network extension** (settings and sign-in window, `fuzevpn/window`
`uninstallNetworkExtension`) turns on-demand off, removes the configuration and
requests the deactivation of the extension. It never ends a running session. It
is offered only while nothing of the VPN is engaged, after a failed connection
too, and asks for a confirmation. The native state is read again first: a
session that macOS restored meanwhile is shown, with its **Disconnect**. The
removal is an explicit stop: it cancels a connection that waits for the network
or for its next attempt, and nothing connects while it runs.
The answer tells what is left: nothing, an extension that macOS removes at the
next restart (`restart_required`), or, once the configuration is gone, an
extension that macOS kept (`extension_uninstall_failed`). The runner remembers
a removal: until the user connects again, neither a launch nor
an automatic resume asks macOS for the extension (they are refused like after
a stop outside the application). After an accepted removal, FuzeVPN unregisters
its login item even when it is awaiting approval. If the item remains, a
separate warning accompanies the extension removal result. Each
account of the Mac remembers its own removal, which releases nothing of a
connection that another account made since.

Outside `/Applications`, macOS refuses the activation and this process can
never connect. The window, and the sign-in window that covers it without an
account, say so as soon as the launch activation has failed
(`networkExtensionError`) and offer to quit; the close button then asks to
quit too instead of hiding the window, because a copy opened from
`/Applications` hands over to the one that still runs.

## Window and menu bar

The red close button hides the window to the menu bar, after leaving full
screen; the Dock icon is hidden while no window is visible. **Quit** (Cmd+Q)
asks Dart first (`closeRequested`), exactly like closing the Windows window. The
tunnel stays with the network extension, but the application itself carries a
**Disconnect** to its end: Quit during one closes once it has ended. Pressing
Quit again hides the window at once (`quit` with `finishingDisconnect`) and the
process ends with the Disconnect, after a minute at most. Quit during the first
start of a kill-switch session also hides the window at once, and the process
ends when the on-demand rule is saved, after 25 seconds at most. Logout and
shutdown terminate the interface without waiting (see
[a Disconnect that is interrupted](network-protection.md#a-disconnect-that-is-interrupted)).
If another application cancels logout, the notice of session end expires
after two minutes and a manual Quit asks for confirmation again.

Launch at login uses `SMAppService.mainApp`. The app checks its status whenever
it becomes active. An item that the user turned off in System Settings gives
`startup_approval_required`. At login the runner starts the Flutter engine
while the window is still hidden. If the user has hidden the menu bar icon,
the runner opens the window so the app remains accessible.

Notifications use `UNUserNotificationCenter` even when the menu bar icon is
hidden. Their switch reflects both the user's choice and the macOS permission.
The app checks permission whenever it becomes active. Turning notifications on
requests permission (`requestNotificationAuthorization`) or opens System
Settings after an earlier refusal. A new choice or permission check supersedes
older reads. A check triggered by returning from a system prompt waits for its
answer before reading the current settings. Each notification replaces the
previous one. The app removes it (`clearNotification`) when a **Disconnect**
has ended. The runner serializes posts, ignores late permission grants for
superseded statuses and clears pending and delivered requests. A connected session
can change owners or routes between checks. If its notification no longer
describes the observed coverage, owner or server, the application clears it
without repeating the banner. A standby that disappears or changes scope also
retires a notice claiming that its protections are still in place, even when
no **Disconnect** was requested. Any newer alert stays in place.

A second launch activates the running instance (LaunchServices and a per-user
lock file).

Dart asks for `windowPresentation` once and the runner then sends it at every
change: whether the window can be seen (not hidden in the menu bar, minimized
or covered), and **Increase contrast** and **Reduce motion** of the
accessibility settings, which Flutter does not read on macOS. The binding of the
application (`ReducedMotionBinding`) hands **Reduce motion** to the animations
of Flutter itself: side menu, dialogs, menus. The connection
page refreshes the duration and the traffic counters only while the window can
be seen. **Settings…** (Cmd+,) in the application menu sends `openSettings`,
and `setMenuTitles` gives the menu bar the language of the interface.

`physicalNetworkId` (automatic network memory) is a SHA-256 digest of the
primary physical service's signature from SystemConfiguration (router address
and hardware address, subnet); it never reads the Wi-Fi name or uses Location
Services, and is null when ambiguous. The digest has no key, so the addresses
can be found again by trying them all: it stays in the memory and storage of
this Mac, and a feature that sends it needs a keyed digest (HMAC) first.
`networkAvailable` comes from `NWPathMonitor` and `systemResumed` from the wake
notification.

The menu bar icon uses the vendored `tray_manager` fork
(`third_party/tray_manager`, see `FUZEVPN-PATCHES.md`). A click opens its
menu, following the macOS convention, and the icon can be hidden from the
settings. macOS does not tell an application that its icon has no room in the
menu bar, for example behind the notch of a MacBook: the red button then hides
the window to an icon that cannot be seen. Opening FuzeVPN again (Applications,
Spotlight) shows the window. Whether macOS tells it that the icon was turned off
in **System Settings → Menu Bar** (macOS 26 and later) is not checked yet (see
the [port status](porting-status.md#10-window-menus-and-notifications)).

## Accounts, devices and sign-in

Browser sign-in uses the `fuzevpn-windows` client identifier, as the Linux
client does; set `--dart-define=FUZEVPN_BROWSER_CLIENT_ID=<id>` when the
service registers a macOS client. The device label is
`FuzeVPN <version> -- macOS <major>.<minor>`.

Signing out keeps the local VPN identity, and with it a record of each account
that enrolled this Mac and of its device there (two identifiers, in the
protected store). An account finds its device again at its next sign-in,
whatever server holds it, also when another account signed in meanwhile: two
accounts that take turns use one place on each. The record goes with the
device: removed, forgotten or given a new identity. Windows keeps the identity
and the record of the last account only.

A connection starts from the configuration stored on the Mac. When no server
answers it and the service can be reached, the application asks for the current
one and tries again once, only if it differs; the kill switch keeps blocking
meanwhile. A Mac removed from the account is added again only by a connection
the user asks for: the connection at launch and an automatic reconnection stop
there and say so.

Removing this Mac first ends the connection in progress, so that no enrollment
reaches the service after the removal, then deletes the keys and profiles of
the Mac. When the answer is lost, a second removal or the next list of devices
finishes the work; a tunnel or a kill switch that is still up stays until a
Disconnect. **Sign out and forget this device** also waits for a first
enrollment in progress, and for a cleanup or a setting being saved, then
removes the device it created. The window shows a stop in progress meanwhile.

A full server leaves the list of locations. The Mac it holds keeps it as its
choice, with OpenVPN as well, until that server refuses it (`server_full`).

The service refuses to move a device (`device_location_locked`) while an
AmneziaWG or OpenVPN profile ties it to its server. A connection to another
server withdraws that profile first. The outcome of a request whose answer is
lost is settled at the next connection: a withdrawal is sent again, and
`404` then means that it was carried out; the first enrollment of a Mac is
sent again on the same server, which restores the device it had created. If
that server still fails with AmneziaWG, a connection the user asks for goes on
when the list of devices shows none that this enrollment can have created.
Should the first server finish the enrollment after that, this Mac holds two
places until the extra device is removed on the Devices page.

## Differences from Windows

| Area | macOS behaviour |
| --- | --- |
| Updates | No in-app updater; the update panel is hidden and no update request is made. Releases are published on GitHub. |
| Diagnostic reports | Collected and exported locally; never uploaded, no diagnostics session is bound to the account. |
| Distribution | One installed application; no portable copy. |
| Multiple users | The VPN configuration is shared by all users of the Mac and keeps the uid of the account that connected. `ownedByAnotherUser` is true while the session of another account runs: the window says so, may disconnect it, and replaces it only when the user connects. Releasing another account's runtime as an administrator is unsupported (not needed). |
| Kill switch | `includeAllNetworks` with an on-demand rule (with split tunnelling: `enforceRoutes` and a blocking standby) instead of Windows Filtering Platform filters; see [network protection](network-protection.md). |
| DNS and WebRTC protections | The extension applies the VPN routes. Settings describe [their scope and exceptions](network-protection.md#dns-and-webrtc-protections) without separate switches. |
| Domain split tunnel | Subdomains are covered as on Windows. Included names are reached through substitute addresses in `240.96.0.0/17`, over IPv4 only; new excluded addresses are routed in spaced batches, because macOS can reset connections when routes change. |
| AmneziaWG tunnel check | The engine asks a fixed DNS question through the tunnel, rotating through its resolvers with up to two queries in flight. One valid reply suffices. The HTTPS request to the API that Windows also accepts would need a provider socket inside its own tunnel. |
| AmneziaWG with split tunnel | Refused, as on Windows. |
| Keyboard shortcuts | Command instead of Control. |
