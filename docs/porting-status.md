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
| `flutter test` | The whole suite passes on Windows and on a macOS host (CI), including the macOS mode tests and the Dart/Swift channel contract test (`test/macos_native_contract_test.dart`), which reads the Swift sources. On macOS the Windows trust-store recovery tests are skipped: dart:io verifies there with the Security framework. |
| Localization generator `--check` | Passes; protected terms are enforced. |
| Go engine | `gofmt`, `go vet` for the host and for darwin arm64 and amd64, and the tests, including the Stealth relay round trip against the patched Xray. |
| Xcode project | `generate_project.py --check` passes and the order of its entries no longer depends on the host. |
| Shell scripts | `bash -n` on every script, plus a review for the bash 3.2 that macOS ships. |
| Native build (CI, macos-15, Xcode 16.4) | `tools/build-native.sh` builds the universal Go engine and the OpenVPN 3 Core dependencies (vcpkg); `tools/build-macos.sh --unsigned` compiles and links the application and the network extension, verifies the bundle layout, both architectures (arm64, x86_64) and the macOS 13.0 deployment target, and produces the unsigned DMG. |
| Swift unit tests | The `RunnerTests` XCTest target passes on the CI. |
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
     `includeAllNetworks` is never combined with excluded routes.
   - With the kill switch and no split tunnelling (`includeAllNetworks`),
     `session.snapshot` reports the `kill_switch` check passed and traffic
     blocked in standby, and the check still passes once tunnelled. On
     macOS 14.4 or later, also check which devices, over USB and over Wi-Fi,
     stay outside the tunnel.
   - **Release blockers for the kill switch with split tunnelling.** These
     sessions run with `enforceRoutes` and the extension's blocking standby
     instead of `includeAllNetworks`, which ignores the tunnel's routes. With
     the kill switch on, split tunnelling in each mode and `tcpdump` on the
     physical interface, check that:
     - excluded routes are honoured with `enforceRoutes` and a claimed default
       route, in standby and in the tunnel, both for a local network prefix
       and for a public range outside the local network;
     - the provider's own sockets (the API relay's upstream connections, the
       direct DNS lookups and the engine's endpoint socket) bypass a standby
       that claims `0.0.0.0/0` and `::/0`;
     - loopback connections to the API relay and to the Stealth relay still
       work in that standby;
     - a process bound to the physical interface (for example
       `curl --interface en0`) goes through the tunnel when connected and is
       dropped in standby;
     - the captive portal sheet still authenticates in that standby;
     - re-applying the tunnel settings (standby to tunnel, tunnel back to
       standby after an engine failure or a reconnect, a batch of excluded
       domains) sends nothing in the clear on the physical interface;
     - after the extension is killed, once and then repeatedly until macOS
       throttles its restarts, the time and the traffic that leave in the
       clear before on-demand restores the standby are measured and stay
       bounded;
     - in standby, `session.snapshot` reports the `kill_switch` check passed
       and traffic blocked in each mode, and the check still passes once
       tunnelled;
     - Xcode and Finder still reach a connected iPhone or iPad
       (`excludeDeviceCommunication` does not apply with `enforceRoutes`).

     If excluded routes turn out to be ignored with `enforceRoutes` too,
     exclude mode goes back to `includeAllNetworks` under the kill switch:
     its exclusions stay ignored, but macOS drops traffic itself while the
     extension is not running. Complement routes under `enforceRoutes`
     (included routes that cover everything but the exclusions, without
     excluded routes) are then the way to honour exclusions, with and
     without the kill switch.
   - The extension's own DNS questions go through the tunnel and their
     replies never reach the system, with the kill switch on and off: the
     AmneziaWG check passes, handshake prompting starts a WireGuard
     handshake, and the listed split-tunnel names are learned for WireGuard,
     Stealth and OpenVPN. The unified log shows no `tap_wake_failed`, and
     `tcpdump` on the physical interface shows no lookup of a listed domain or
     of a subdomain, also while the VPN resolvers do not answer.
   - With split-tunnel domains, a connection applies the tunnel settings a
     second time once the listed names are learned. That second application
     drops no established connection and sends nothing in the clear, and
     cancelling during the lookup ends the attempt with
     `connection_cancelled`.
   - Included domains, for WireGuard, Stealth and OpenVPN (with and without
     **DNS protection**), kill switch on and off:
     - macOS accepts the route of `240.96.0.0/17` and sends its traffic into
       the tunnel (`netstat -rn -f inet`, `route -n get 240.96.0.1`). Without
       this, included names are unreachable, but nothing leaks;
     - `scutil --dns` shows a resolver for each listed domain, with the VPN
       DNS servers only, and none of the domains among the search domains;
     - `dscacheutil -q host -a name <subdomain>` and
       `dns-sd -G v4v6 <subdomain>` give addresses of that range and no IPv6
       address, also for a subdomain that is an alias (CNAME) and for one
       looked up just before connecting. (`dig` without `@<VPN DNS server>`
       asks the physical network.) A page, a download, `ping`, HTTP/3 and an
       SSH session work with a subdomain;
     - `tcpdump` on the physical interface shows no packet to the real address
       of a subdomain, on the first connection either;
     - Chrome, Safari and Firefox open a subdomain without a local network
       permission prompt;
     - whether a virtual machine in NAT mode that uses the DNS of the Mac
       reaches a listed name and a subdomain (it probably does not);
     - after the VPN stops, or restarts without split tunnelling, the names
       work again within a minute.
   - Excluded domains: the first connection to a new subdomain already uses the
     physical interface, the answer is not delayed by more than a second, a
     fifth new subdomain within a minute stays in the VPN, and the connections
     that a change of routes resets are counted.
   - On-demand reconnection works after a restart, after a shutdown, before
     login, across logout and across a fast user switch: the unified log
     shows the stop reason (`provider stop_reason`) and the record is
     replayed, also when the first replay fails without a network and only
     a later retry, a network change or a wake succeeds.
   - Which stop reason macOS gives at a restart, a shutdown, a logout, a
     fast user switch, when another VPN configuration is enabled and when
     the extension is deactivated, and that `kern.bootsessionuuid` is
     readable in the extension's sandbox (else the boot time is used) and
     changes at each restart.
   - Whether on-demand tries to start the session again between the stop of
     a restart or a shutdown (a user stop) and the end of that boot session,
     and which stop reason the session gets when an update replaces the
     extension. If either is a user stop, the extension's refusal in the
     same boot session records a release, so the next boot does not restore
     the session and the application turns on-demand off. The refusal would
     then have to keep the user stop and its boot session instead of
     recording a release, the application still turning on-demand off in
     that boot session.
   - Turning FuzeVPN off in System Settings, in the VPN menu and with
     `scutil --nc stop`, with the kill switch on: the restart that on-demand
     attempts is refused (`provider on_demand_refused stopped_outside_app`),
     nothing stays blocked, the application turns on-demand off and does not
     reconnect by itself, and a restart afterwards does not restore the
     session. Also with the application closed, then opened.
   - Whether a refused on-demand start raises a system alert, and how often
     on-demand retries it before the application turns the rule off.
   - Whether macOS turns `isOnDemandEnabled` off when the user disconnects
     from System Settings or the VPN menu.
   - What `fetchLastDisconnectError` returns after a refused start (the
     provider's error directly or wrapped), after a clean stop from System
     Settings, and whether a later clean stop or a successful start clears
     an earlier error: the application reads it at every `disconnected`
     notification except the one that ends a session that was up (a crash,
     an update), and before an automatic reconnection only when no such end
     came since the last start, so an earlier refusal that is still returned
     at a notification that changes nothing (at launch) or after a failed
     start would be taken for a stop outside the application. An earlier
     error still returned at a clean stop made in System Settings would also
     hide that stop: without the kill switch, or with on-demand already off,
     it is then not taken for a stop outside the application, and the window
     reconnects by itself. If earlier errors are returned again, the
     application should remember the last error it read and treat the same
     one read again like no error, at least for the refusal codes (a refusal
     never ends a session that was up).
   - An automatic reconnection of the window that arrives while on-demand's
     restart after a stop in System Settings is connecting ends with
     `connection_cancelled` and starts no session. So does its connection
     when FuzeVPN is turned off in System Settings between its prepare and
     its connection, and the next automatic reconnection after a stop made
     there without the kill switch while the window's own reconnection
     ran.
   - After a stop in System Settings, a Connect that starts a server-side
     OpenVPN location change without the kill switch, or that waits for one
     already running, connects once the change is ready.
   - A logout cancelled by another application: two minutes later, a stop
     in System Settings is again seen as a stop outside the application.
   - A fast user switch, away and back, while connected without the kill
     switch: if macOS stops the session, the application does not take it
     for a stop outside the application, and the window reconnects; a stop
     in System Settings ten seconds after coming back is again one.
   - Connecting from System Settings: with the kill switch and no earlier
     Disconnect it restores the session; otherwise it is refused
     (`start_requires_app` without the kill switch).
   - Disconnect in the application, then a restart: the session stays off,
     also when on-demand was already off or no session ran at the
     Disconnect (a start from System Settings is then refused).
   - Removing the configuration in System Settings while connected: the
     record is deleted and the application does not recreate the
     configuration by itself.
   - Stopping the session while a connection is in progress: the connection
     ends with `connection_cancelled`, and no restore record or running
     session is written after the stop.
   - An update of the application that replaces the extension while
     connected without the kill switch is not taken for a stop outside the
     application, nor, with the kill switch, while the session waits in its
     blocking standby and the relaunched application resumes it: on-demand
     stays on and the resumption connects.
   - Killing the extension (`sudo kill -9`) with the kill switch on:
     on-demand restarts it, the record is replayed, and the application does
     not take it for a stop outside it.
   - Enabling another VPN configuration turns `isEnabled` off for
     FuzeVPN's: the application then reports a stop outside it, and no
     automatic reconnection or launch connection enables FuzeVPN's
     configuration again (the other one stays enabled).
   - The status notifications the application receives for a refused start
     (`connecting`, then `disconnected`), and that saving on-demand off while
     no session runs starts none.
   - A new provider instance serves every session (the provider also resets
     its stop state at each start).
   - Two macOS accounts: a Disconnect by one is not undone by the other's
     FuzeVPN, and a logout with the kill switch on restores the session for
     the next account.
   - Long `handleAppMessage` replies are not cut short. A connection can
     take up to 75 s.
   - Stealth follows the network: after undocking, turning Wi-Fi off and on,
     switching to a tethered iPhone or waking on another network, traffic
     resumes within seconds with raw and XHTTP entries. The unified log shows
     `stealth path_changed` (info level) for each reported change and each
     wake, and no run of `xray_bind_failed`. An entry socket opened while no
     physical interface was known never enters the tunnel.
   - When an interface returns after a period without one, WireGuard and
     AmneziaWG rebind at once and OpenVPN reconnects its transport.
4. **Protocols against production servers:**
   - plain WireGuard through amneziawg-go with no obfuscation;
   - AmneziaWG;
   - Stealth;
   - OpenVPN, including the vcpkg build of its dependencies and acceptance
     of the `CN=FuzeVPN macOS` certificate request.

   Also confirm the WireGuard MTU (1420 is assumed).
5. **Release.** The darwin Flutter artifacts are pinned for both
   architectures
   ([development guide](development.md#darwin-flutter-artifacts)). The
   Intel values have not run on an Intel Mac yet; the first bootstrap there
   checks them. Then sign with Developer ID, notarize, staple, and install
   from the DMG on a clean Mac.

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
- With the kill switch and a split tunnel in either mode, protection is
  route-based (`includeAllNetworks` ignores the tunnel's routes). If the
  extension itself stops, traffic can leave outside the tunnel until
  on-demand restarts it: the listed ranges and domains in include mode, all
  other traffic in exclude mode.
- The AmneziaWG tunnel check is one DNS question through the tunnel. Windows
  also accepts an HTTPS request to the API, which on macOS would need a
  provider socket inside the provider's own tunnel.
- The 18 new strings have not been reviewed by native speakers.
- Diagnostic reports keep the v1 schema, so the macOS timeline is stored
  under its `windows` fragment.
- Logging out or shutting down never waits for the VPN: the system
  extension outlives the application.

See also the [network protection limitations](network-protection.md#known-limitations).
