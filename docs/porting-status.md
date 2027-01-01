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
| Localization | The texts that exist only on macOS, in `source.json` and all 70 catalogs. |

## How it has been checked

The rows about the CI describe its last run on macOS. Any change of the Dart,
Swift, Go or Objective-C++ code has to pass them again.

| Check | Result |
| --- | --- |
| `flutter analyze` | No issues. |
| `flutter test` | The whole suite passes on Windows and on a macOS host (CI), including the macOS mode tests and the Dart/Swift channel contract test (`test/macos_native_contract_test.dart`), which reads the Swift sources. On macOS the Windows trust-store recovery tests are skipped: dart:io verifies there with the Security framework. |
| Localization generator `--check` | Passes; protected terms are enforced. |
| Go engine | `gofmt`, `go vet` for the host and for darwin arm64 and amd64, and the tests, including the Stealth relay round trip against the patched Xray. |
| Xcode project | `generate_project.py --check` passes and the order of its entries does not depend on the host. |
| Shell scripts | `bash -n` on every script, plus a review for the bash 3.2 that macOS ships. The build, signing and notarization scripts also run with stand-ins for Apple's tools (`tools/tests/release-scripts-test.sh`). |
| Signed release (CI, macos-15) | The release workflow ran for the tags `v0.9.1` and `v0.9.2` on 30 December 2026, with the Developer ID certificate and both provisioning profiles: Apple accepted the application and the DMG, both tickets are stapled, and `spctl` answers `Notarized Developer ID`. Neither build has been installed on a Mac yet. |
| Native build (CI, macos-15, Xcode 16.4) | `tools/build-native.sh` builds the universal Go engine and the OpenVPN 3 Core dependencies (vcpkg); `tools/build-macos.sh --unsigned` compiles and links the application and the network extension, verifies the bundle layout, both architectures (arm64, x86_64) and the macOS 13.0 deployment target, and produces the unsigned DMG. |
| Native unit tests | Both XCTest targets pass on the CI: `RunnerTests` (application, shared messages and policies) and `TunnelTests`, which compiles the code of the network extension. They start no tunnel. |
| Running on a Mac | **Not done yet.** Nothing has been launched: the system extension, the tunnels and the user interface on macOS are untested. |

## To validate on a Mac

Everything below needs a real Mac. The sections follow the order of the work:
the build, then the release blockers of the kill switch, then the rest. Run the
tests of the network extension on macOS 13, 14 and 15.

In every test, "nothing leaves in clear" is read with `tcpdump` on the physical
interface (`en0` here), where only the traffic with the VPN server and what
macOS always exempts may appear. The messages in the form `provider …` are in
the unified log:

```sh
sudo tcpdump -ni en0 not arp and not port 67 and not port 68
log stream --info --predicate 'subsystem BEGINSWITH "com.fuzevpn.app"'
```

To end the extension without the application, as a crash does:

```sh
sudo pkill -9 -f com.fuzevpn.app.tunnel
```

### 1. Build and development signing

- Run `tools/bootstrap-macos.sh`, then `tools/build-macos.sh --unsigned`
  (Xcode 16), then the `RunnerTests` and `TunnelTests` XCTest targets. The CI
  does this; a local build checks the developer setup. Then launch the unsigned
  application: it only shows that the window, the menus and the menu bar extra
  appear. Without Keychain access it keeps no session and no setting, so every
  other test needs the signed build below.
- With `FUZE_SIGNING = development`
  ([development guide](development.md#running-the-network-extension)), check the
  activation of the extension, the approval prompt, the replacement by a new
  build number and the removal from the settings page.
- With FuzeVPN open and disconnected, turn its extension off in **System
  Settings → General → Login Items & Extensions → Network Extensions**, then
  connect: the window asks for the approval instead of a general error, and a
  connection works once the extension is allowed again.
- On a Mac without the FuzeVPN VPN configuration, connect and refuse the request
  of macOS to add it, then **Disconnect** if it is offered, or **Sign out and
  forget this device**; the same with **Cancel** before the refusal: macOS asks
  once for each connection, never for these. Leave the request open for ten
  seconds, before and after **Cancel**: the window says that macOS expects an
  answer, traffic passes, and the window goes back to disconnected within a few
  seconds of either answer, with no VPN started.

### 2. Release blockers of the kill switch

#### Interval without an extension

The protection guide promises nothing for the time between the end of a session
that nobody stopped and the next one, which the on-demand rule starts. Measure
it with the kill switch on, connected, first **without split tunnelling**
(`includeAllNetworks`), then in each split tunnelling mode (`enforceRoutes`),
with a loop of `curl -4 -m 2 https://1.1.1.1` and `tcpdump` on the physical
interface:

- end the extension once, with the application open, then closed. Note the time
  until the standby is back, whether anything leaves in clear meanwhile and,
  without split tunnelling, whether macOS drops it. The restore record is then
  replayed, and the application does not take the end for a stop outside it;
- end it again as soon as it is back, until macOS slows its restarts down, and
  note the longest interval;
- with the application closed, end it and put the Mac to sleep at once, for a
  few minutes, then wake it. Note whether the session comes back, after how long
  and what leaves in clear. macOS does not promise to start it again;
- replace it with another build while connected, with the same measurements.

These results decide the following:

- if traffic leaves in clear without split tunnelling, the protection guide must
  say that both routing modes have this limit;
- if macOS leaves the extension down for long in either mode, the settings must
  warn about it.

#### Routes of the standby and of the tunnel

A kill switch with split tunnelling runs with `enforceRoutes` and the blocking
standby of the extension, since `includeAllNetworks` ignores the routes of the
tunnel; the two are never combined. With the kill switch on, in each split
tunnelling mode, check that:

- excluded routes are honoured with a claimed default route, in standby and in
  the tunnel, both for a local network prefix and for a public range outside
  the local network. Reports on Apple's forums contradict each other (threads
  730456, where they are ignored, and 832079, where the rest of the traffic is
  lost). Repeat with a connection of each protocol without the kill switch;
- routes that the network announces do not take traffic out of the tunnel or of
  the standby: a DHCP server that sends option 121 with `0.0.0.0/1`,
  `128.0.0.0/1` and a route to one public `/24`, before the connection and at a
  renewal of the lease while connected, also without the kill switch. Apple's
  documentation of the VPN profile and thread 832079 say that `enforceRoutes`
  does not apply to the default route, which is why the sessions also claim both
  halves of each family: check that macOS accepts them (`netstat -rn`) and that
  the tunnel is still the primary interface (`scutil --nwi`);
- a process bound to the physical interface (for example
  `curl --interface en0`) goes through the tunnel when connected and is dropped
  in standby;
- applying the tunnel settings again (standby to tunnel, tunnel back to standby
  after an engine failure or a reconnection, a batch of excluded domains) sends
  nothing in clear.

If excluded routes turn out to be ignored with `enforceRoutes` too, or the
announced routes to win, the choice for exclude mode depends on the interval
measured above:

- if macOS does drop traffic without an extension under `includeAllNetworks`,
  exclude mode goes back to it under the kill switch: its exclusions are
  ignored, but nothing leaves while the extension is not running;
- if it does not, going back brings no such protection. Exclude mode then keeps
  `enforceRoutes` with complement routes: included routes that cover everything
  but the exclusions, without excluded routes.

Complement routes are the way to honour the exclusions in both cases, with and
without the kill switch.

#### What must stay out of the tunnel

With the kill switch on, without split tunnelling and then in each of its modes,
in standby and in the tunnel:

- the provider's own sockets (the upstream connections of the API relay, the
  direct DNS lookups, the socket of the engine to the server) leave by the
  physical interface, also under a standby that claims `0.0.0.0/0` and `::/0`;
- loopback connections to the API relay and to the Stealth relay work;
- the sign-in sheet of macOS opens on a Wi-Fi network with a captive portal and
  signs in. A portal opened in a browser stays blocked, and works after a
  **Disconnect**;
- note which devices stay outside the tunnel, over USB and over Wi-Fi:
  Xcode and Finder with an iPhone or an iPad (without split tunnelling, macOS
  exempts them from macOS 14.4; `excludeDeviceCommunication` does not apply with
  `enforceRoutes`);
- in standby, `session.snapshot` reports the `kill_switch` check passed and
  traffic blocked, and the check still passes once tunnelled.

#### The tunnel must not feed itself

With WireGuard, then AmneziaWG, the kill switch off, then on, the application
quit and a page that reloads: turn Wi-Fi off for 4 minutes and on again; put the
Mac to sleep and wake it out of range of any network, then come back. During the
outage the extension uses no notable CPU time and
`sudo tcpdump -ni utunN udp and host <server>` stops after a few packets at
most; after it, pages load again within seconds. Note whether the unified log
shows `wg_loop`: macOS then does send the datagrams of the extension into its
tunnel. If it does so right after a Connect, without any change of network, the
connection still succeeds within 8 seconds.

#### One tunnel interface per process

The engine takes the first utun descriptor of the extension
(`fz_find_utun_fd`), as WireGuard's own application does. Two of them would mean
that a session can start on the interface of an earlier one, connected without
any traffic.

- Stop the VPN in System Settings during a connection, then connect in the
  application within a few seconds: note whether both provider instances live in
  the same process with two utun interfaces, and check that no packet of the new
  session is lost to the drain of the old one. A new instance is expected for
  every session: one that is reused resets its stop state, its phase and its
  network monitor at each start, but not the caches of the engines.
- With the application connected, then during about twenty quick
  Disconnect/Connect cycles and after the previous test, run:

  ```sh
  sudo lsof -nP -p "$(pgrep -d, -f com.fuzevpn.app.tunnel)" | grep utun_control
  ```

  The extension must show one unit, or two (the engine's duplicate descriptor)
  with the same number. With two numbers, the descriptor must be chosen by the
  interface.

### 3. Kill switch: starts, restarts and Disconnect

#### Starts of the application under the on-demand rule

With the kill switch on, with and without split tunnelling, `tcpdump` on the
physical interface:

- first connection on a Mac where no VPN was ever added, such as a virtual
  machine put back to that state before each attempt. A single public report,
  about another VPN client on macOS 26 and 27, saw macOS write the first
  configuration again about 50 ms after its save, without `includeAllNetworks`,
  and keep the next save. FuzeVPN reads a new configuration half a second after
  its save and saves it once more if it changed; this was only tried with a
  simulated macOS. Log every change of
  `/Library/Preferences/com.apple.networkextension.plist` with its time
  (`stat -f %Fm`) and its `IncludeAllNetworks` and `EnforceRoutes` (`sudo
  plutil -p`), and note how long after the first save macOS writes again, and
  whether it does so after the second one. The unified log shows `macOS changed
  the new configuration` when FuzeVPN saves it once more. At the end,
  `IncludeAllNetworks` must be on for FuzeVPN, or `EnforceRoutes` with split
  tunnelling or without the kill switch. If macOS writes later than half a
  second after the first save, that wait has to change. Not covered: a change
  after that read or after the second save. The connection can then be refused
  with a weaker session left up, never announced as connected in the
  simulation; the window says that the protection cannot be confirmed and asks
  for a Disconnect. A session that someone starts outside FuzeVPN during the
  second save itself is refused too, but can then pass for protected:
  Disconnect before connecting again. One started before that save leaves the
  changed configuration saved, with its rule on, until the next connection or
  Disconnect; if it ends by itself, as it does without the kill switch, the
  refusal has no message. Two accounts that connect for the first time within
  the same half second can also cancel the first one;
- resume from the blocking state while the rule is on: `startVPNTunnel` with
  options succeeds, also when an on-demand start comes first (the prepare or the
  connection is then sent to that session), and nothing leaves in clear;
- make a start fail in that state (for example a debug build whose `startTunnel`
  returns an error): the rule stays on, and without split tunnelling the window
  says that the state of the VPN cannot be confirmed, with **Disconnect**, which
  gives the network back;
- connected, turn split tunnelling on, then off, and connect again:
  `provider restart_announced` appears before the settings are saved and again
  just before the stop, on-demand's start is not refused
  (`stopped_outside_app`), and the time and the traffic between the two sessions
  are measured. `stopVPNTunnel()` is expected to reach the extension with the
  user's stop reason (`provider stop_reason 1`): if it is another one, the
  announcement changes nothing;
- `kill -9` the application during a first connection, between the start of the
  session and the save of the rule, then launch it again: the rule is back
  within about 5 seconds (`on-demand rule put back`). Quit at the same moment
  ends the application only once the rule is saved;
- put the Mac to sleep for a minute during a session start: the start goes on
  after the wake instead of failing at once. The same while OpenVPN connects to
  a server that does not answer yet: the attempt keeps the rest of its 25
  seconds after the wake, and succeeds if the server answers in that time;
- make a first connection fail, without split tunnelling: from a disconnected
  application, turn Wi-Fi off, connect, wait for the error, turn Wi-Fi on and
  watch for 60 seconds. `scutil --nc status "FuzeVPN"` stays disconnected or
  falls back to it, an HTTPS request works, and the window goes on showing no
  VPN. Note whether macOS starts the session again with the options of the first
  start (`provider on_demand_refused start_requires_app`) or without them
  (`stopped_outside_app`), and whether it drops traffic while it tries. The same
  after a connection that works and a **Disconnect**, and after **Cancel**
  instead of the error;
- on macOS 14, connect 20 times in a row without split tunnelling: a session
  that `includeAllNetworks` ends just after its start and brings back in the
  same second (thread 739377 of Apple's forums, seen on macOS 14.0) is not
  reported as a failed connection. The unified log shows no
  `session start failed` before a connection that works. If one fails this way,
  note how long the session stayed down;
- Long `handleAppMessage` requests return their actual result. For a WireGuard
  connection or reconnection, let the last candidate answer near the end of
  the 65-second attempt budget. Delay the final settings by 18 seconds, once
  with success and once with a refusal followed by a slow return to standby.
  Repeat with cancellation. The application allows 115 seconds for the
  final reply including settings and cleanup. Delay a successful reply past
  that deadline. A final 1.5-second status read recovers its result only
  for that request and while the same engine is running. With the kill switch
  on and traffic already blocked, the window sends no other message meanwhile,
  and NetworkExtension may close the channel after about 60 seconds without a
  new one. Note whether the application then receives no reply at all (nil,
  reported as `broker_unavailable`) at about 60 seconds while the extension goes
  on connecting, and how long the window takes to show the session. Only in that
  case does a connection in progress need a `session.status` every 20 to 30
  seconds.

#### Restarts, logout and updates

- Which stop reason (`provider stop_reason`) macOS gives at a restart, a
  shutdown, a logout, a fast user switch, when another VPN configuration is
  enabled, and when the extension is deactivated or replaced by an update. If an
  update gives a user stop, the extension refuses on-demand's starts until the
  application connects, and the application turns on-demand off.
- `kern.bootsessionuuid` is readable in the sandbox of the extension (else the
  boot time is used) and changes at each restart.
- With the kill switch on, connected, with the application open, then closed:
  restart the Mac, shut it down, log out and back in, switch users. On-demand
  starts the session again, before login too, and the restore record is
  replayed, also when the first replay fails without a network and only a later
  retry, a network change or a wake succeeds. It is also restored when the
  unified log shows `provider on_demand_refused` between the stop and the end of
  that boot session: such a refusal keeps the restore record for 5 minutes, so
  it must not undo the kill switch.
- Connected with the kill switch on, with and without split tunnelling, restart
  the Mac with Wi-Fi off and open the application: within a few seconds it says
  that macOS may start the VPN by itself (or, without split tunnelling, after
  about 15 seconds, that the state of the VPN cannot be confirmed), offers
  **Disconnect** in the window and in the menu bar, and keeps the protection settings locked. After that Disconnect, the settings
  can be changed and nothing starts once Wi-Fi is back on. The same with **Sign
  out of account** instead, after a connection with WireGuard, then with
  OpenVPN.
- An update of the application that replaces the extension while connected
  without the kill switch is not taken for a stop outside the application, nor,
  with the kill switch, while the session waits in its blocking standby and the
  relaunched application resumes it: on-demand stays on and the resumption
  connects.
- With the kill switch on and the session blocked, install another build, open
  it and choose **Cancel** while macOS replaces the extension: measure the time
  until the network is back. The wait for macOS no longer counts; the stop itself
  may still wait for the extension that is replaced.
- Connected with the kill switch on without split tunnelling, move the
  application to the Trash, accept the removal of the extension, then install
  FuzeVPN again and ignore the approval that macOS asks for, once signed in and
  once signed out. Note whether the VPN configuration and its on-demand rule are
  still there, whether traffic is dropped, and which states
  `scutil --nc status "FuzeVPN"` shows. If the rule is there, the window shows
  an error within about 20 seconds, without flickering between two states, names
  the approval, and its **Disconnect** gives the network back. The same after a
  transfer from another Mac with Migration Assistant (whether the rule is
  transferred is not known).

#### Disconnect

- With the kill switch on, **Disconnect** then **Quit** at once, from a tunnel
  and during a connection: the dialog closes the application once the session
  has ended. With **Quit** pressed twice, the window goes at once and the
  process ends a few seconds later. Network access is back in both cases.
- **Disconnect**, then restart the Mac: the session stays off, also when
  on-demand was already off or no session ran at the Disconnect (a start from
  System Settings is then refused).
- `kill -9` the application during a **Disconnect**: the extension ends the
  session within about 5 seconds (`provider released_session_ended`), or the
  next launch finishes it (`finishing an interrupted disconnect`), and the
  window shows **Disconnected** without reconnecting, also with the launch
  connection on.
- With the kill switch on, end the extension while connected (`sudo pkill -KILL
  -f com.fuzevpn.app.tunnel`), then **Disconnect** at once, before the window
  shows the change: the VPN does not come back, also when the click comes a few
  seconds later, while the rule starts a new session or just after.
- Open the application and press **Disconnect** while the extension replays the
  record (server unreachable): the session ends within a few seconds, not after
  the end of the attempt, also when the record is an OpenVPN connection and the
  application prepares a WireGuard one. One click is enough, also between two
  attempts and at the moment when the server answers again. The session of
  another account can need a second one, and so can a rare case with this one
  (see the [known limitations](network-protection.md#known-limitations)).
- A **Disconnect** that macOS does not save, with a debug build that answers
  NEVPNError 5 for the `on_demand_disable` stage, with and without split
  tunnelling: the session ends all the same, on-demand's starts are refused, and
  the window says that the end of the kill switch was not saved. Check whether
  the network is back in each case, and that removing the configuration in
  System Settings gives it back otherwise. The same **Disconnect** while no
  session runs, then a page loaded in Safari: if on-demand starts the session,
  the application ends it within a few seconds (`finishing an interrupted
  disconnect`), the window does not show it connected, and the starts that
  follow are refused.
- The time between a click on **Disconnect** and the first successful HTTPS
  request, with the kill switch and no split tunnelling, with
  `includeAllNetworks` turned off by the Disconnect, then with a debug build
  that leaves it saved. If the first is not shorter, nothing else needs that
  change; if saving it off while the session runs restarts the session or fails,
  remove it from the release.
- Freeze the extension while connected (`sudo pkill -STOP -f
  com.fuzevpn.app.tunnel`), wait until the window says that the state can no
  longer be confirmed, then click **Disconnect**, which fails. Let the extension
  run again (`sudo pkill -CONT -f com.fuzevpn.app.tunnel`), or let macOS end it:
  within 10 seconds the window shows the real state, disconnected, blocked or
  connected, and never an interruption that the user did not cause. Note how
  long macOS takes to end the session.
- Cancel a connection while macOS starts the session, then while it applies the
  network settings, with the kill switch on and off: the first **Cancel** ends
  it at once, network access is back, and the next connection succeeds.
- End the extension while it handles a WireGuard connection (`sudo pkill -9 -f
  com.fuzevpn.app.tunnel`, with a server that does not answer), then click
  **Cancel**, with the kill switch on and off. Measure the time until the window
  accepts another action and, with the kill switch on, until **Disconnect** gives
  the network back. If macOS never answers the message in progress, both wait for
  its deadline, up to about 2 minutes. Only in that case should a connection in
  progress end with its session, one or two seconds later so that a reply on its
  way still counts.
- Connected with the kill switch on, turn the VPN off in System Settings, choose
  **Sign out and forget this device** in the application, sign in again and
  connect with the server unreachable (its address blocked in the router):
  `provider restore_record_abandoned` appears at that start, and once the
  extension is ended without the application, the next one stays in standby.
- **IPv4 only** without the kill switch: a connection that fails, and an OpenVPN
  session ended by the server, leave no VPN connected in System Settings. The
  same about 3 minutes after the application is ended with `kill -9` during a
  connection that then fails (`provider idle_session_ended`).

### 4. Stops outside the application

- With the kill switch on and the application open, turn FuzeVPN off in System
  Settings, in the VPN menu and with `scutil --nc stop`. The restart that
  on-demand attempts is refused (`provider on_demand_refused
  stopped_outside_app`), the application turns on-demand and
  `includeAllNetworks` off and does not reconnect by itself, and a restart of
  the Mac does not restore the session.
- The same stop with the application closed, first without split tunnelling:
  does macOS keep dropping traffic while the extension refuses each start? After
  the stop, run `scutil --nc status "FuzeVPN"`, then
  `curl -4 -m 10 https://1.1.1.1` and load a page in Safari, at once and one
  minute later. Then open FuzeVPN without connecting: the network must be back
  within a few seconds, and `scutil --nc status "FuzeVPN"` must stay
  disconnected. Do it again and choose **Remove Configuration…** instead: the
  network must be back at once. If traffic is dropped until then, the protection
  guide must say so instead of "may", and lifting the block without the window
  needs a small agent of the user session. Also with split tunnelling, where
  nothing should be dropped, and with a restart 6 minutes after the stop, which
  must not restore the session.
- For the refused starts of these tests:
  - whether macOS shows a system alert, how often on-demand tries again before
    the application turns the rule off, and which status notifications the
    application receives (`connecting`, then `disconnected`);
  - whether macOS turns `isOnDemandEnabled` off by itself when the user
    disconnects from System Settings or the VPN menu, and that saving on-demand
    off while no session runs starts none.
- What `fetchLastDisconnectError` returns after a refused start (the provider's
  error directly or wrapped), after a clean stop from System Settings, and
  whether a later clean stop or a successful start clears an earlier error. The
  application reads it at every `disconnected` notification except the one that
  ends a session that was up (a crash, an update), and before an automatic
  reconnection, or after its start failed, only when no such end came since the
  last start seen. In doubt, that start only failed: the kill switch stays on
  and, without split tunnelling, the window says that the state of the VPN cannot
  be confirmed:
  - an earlier refusal that is still returned after a failed start that was seen
    (`connecting`) would be taken for a stop outside the application (one at a
    notification that repeats the end of a session is not);
  - an earlier error still returned at a clean stop made in System Settings
    would hide that stop: without the kill switch, or with on-demand already
    off, the window then reconnects by itself.

  If earlier errors are returned again, the application should remember the last
  error it read and treat the same one read again like no error, at least for
  the refusal codes (a refusal never ends a session that was up).
- With the kill switch off and the window open, end the VPN service of macOS
  while connected (`sudo pkill -9 nesessionmanager`). Record the status that the
  application receives (`disconnected` or `invalid`), what
  `fetchLastDisconnectError` returns (with a debug build that logs it) and the
  `provider stop_reason`. Without an error, the application takes this end for a
  stop of the user (`stopped outside the application: user_stop`): the window
  shows **Disconnected** without a notice and does not reconnect, while traffic
  is in clear. Only in that case is a correction needed, and a VPN turned off in
  System Settings must still stay off.
- A stop that macOS does not report, which the extension then refuses to undo
  (`automatic resume refused` in the unified log). Nothing reconnects, and
  **Connect** then works at the first press, after each of these:
  - with the kill switch on and the window open, turn Wi-Fi off, stop FuzeVPN in
    System Settings, turn Wi-Fi on and wait 60 seconds;
  - stop it in System Settings during an automatic reconnection (server
    unreachable), with and without the kill switch;
  - stop it there with the window open, put the Mac to sleep at once, wake it
    and wait 60 seconds.
- With the kill switch on, the server unreachable and the window blocked between
  two of its attempts, turn FuzeVPN off in System Settings a few seconds before
  the next one. The window shows **Disconnected** and starts nothing, also when a
  network change comes just after the stop.
- An automatic reconnection of the window that arrives while on-demand's restart
  after a stop in System Settings is connecting ends with `connection_cancelled`
  and starts no session. So does its connection when FuzeVPN is turned off in
  System Settings between its prepare and its connection, and the next automatic
  reconnection after a stop made there without the kill switch while the
  window's own reconnection ran.
- Stop the session while a connection is in progress: the connection ends with
  `connection_cancelled`, and no restore record or running session is written
  after the stop.
- After a stop in System Settings, a **Connect** that starts a server-side
  OpenVPN location change without the kill switch, or that waits for one already
  running, connects once the change is ready.
- Remove the configuration in System Settings while connected: the record is
  deleted and the application does not create the configuration again by itself.
- Enabling another VPN configuration turns `isEnabled` off for FuzeVPN's: the
  application then reports a stop outside it, and no automatic reconnection or
  launch connection enables FuzeVPN's configuration again (the other one stays
  enabled).
- Connect from System Settings: with the kill switch and no earlier Disconnect
  it restores the session; otherwise it is refused (`start_requires_app` without
  the kill switch). With the kill switch on and FuzeVPN's on-demand rule turned
  off in System Settings, stop the session there, then restart the Mac: a
  connection from System Settings is refused too, and one in the application
  works.
- A logout cancelled by another application: two minutes later, a stop in System
  Settings is again seen as a stop outside the application.
- A fast user switch, away and back, while connected without the kill switch: if
  macOS stops the session, the application does not take it for a stop outside
  the application, and the window reconnects; a stop in System Settings ten
  seconds after coming back is again one.
- Whether macOS hands the start options of another process to the extension:
  from a small program without entitlements, call `SCNetworkConnectionStart` on
  the FuzeVPN service with the user options `{"fuzevpn.request": …}`, a
  `wireguard.prepareConnection` request with the kill switch off, while the saved
  configuration has it on with split tunnelling. If the extension logs
  `provider start_options_mismatch`, they arrive: it must hold the saved kill
  switch, and the window must show the traffic as blocked. The start options of
  the application must never log it. Then the other way round, with the saved kill
  switch off, nothing connected and a request with the kill switch on. After a
  **Disconnect**, the extension refuses it unless it carries the `epoch` of the
  saved configuration: restart the Mac while connected instead. If the options
  arrive, the extension is expected to hold the traffic of the Mac until a
  **Disconnect** or a stop in System Settings. Check that both give the network
  back.
- Two FuzeVPN configurations: at a first connection, leave the request to add the
  VPN configuration open, end the application with `kill -9`, open it again,
  connect and accept both requests. Note whether **System Settings → VPN** lists
  FuzeVPN twice and whether macOS keeps only one of them enabled. If it does, a
  connection, a **Disconnect** and another connection work, and the CPU time of
  FuzeVPN and of `nesessionmanager` stays low with the window open and nothing
  connected. With both disabled by another VPN configuration, the connection and
  **Disconnect** are refused until one is enabled or removed there. A stop in
  System Settings may show an interruption first, then **Disconnected**: nothing
  starts the VPN again.

### 5. Recovery

#### Without the application

With the kill switch on, connected, then with the application quit unless said
otherwise:

- make the server end the OpenVPN session (delete the device from another one; a
  server that only stops answering does not end it, OpenVPN goes on retrying):
  the log shows `provider engine_stopped`, nothing leaves in clear, and the
  extension reconnects by itself once the server accepts it again. With a server
  that ends each session at once, the attempts are 5 s, 15 s, 30 s, 1 min,
  2 min, then 5 min apart (`provider restore_failed`);
- with the network cut, connect in the application, then quit it during its
  attempts and give the network back: the extension reconnects by itself within
  about 3 minutes, to the last server that worked. The same after an attempt
  with another protocol that failed;
- while the extension retries, turning Wi-Fi off and on starts an attempt within
  about 5 seconds;
- whether macOS ever refuses the blocking settings after an engine stop
  (`provider standby_after_stop_failed`), or answers them after the 20 s wait:
  the extension then applies them again within seconds, and the window does not
  show a tunnel;
- resumed AmneziaWG sessions: end the extension, open the application and let it
  resume AmneziaWG. Quit it again and restart the Mac: the extension reconnects
  by itself. The same after a change of server that failed;
- renewed Stealth access, connected with Stealth and the application open until
  the time of the renewal (`refresh_after`), without a sleep:
  `provider restore_record_renewed` appears in the unified log when the
  credentials changed. Quit the application and end the extension: it reconnects
  by itself. Then, with the application closed, repeat it after `valid_until`,
  or ask the service whether an entry stops working at that date: if it does
  not, remove **Stealth with the application closed for long** from the known
  limitations.

#### With the application open

- With the kill switch on, then off, cut the Internet access of the router for
  10 minutes, Wi-Fi staying connected, then give it back. The window reconnects
  by itself within 5 minutes, with a notification of the connection. During the
  outage, each of the first five attempts that fail is notified, in place of
  the previous one, and the later ones are not. **Disconnect** then gives the
  network back and nothing reconnects afterwards.
- With the kill switch on, connected, restart the server: the extension and the
  window both try to resume. The tunnel that comes back first is kept (the
  unified log shows a single successful connection).
- Kill switch off, window closed: end the extension without the application and
  check in the application trace that the reconnection starts about 10 seconds
  later, also after the window has been closed for ten minutes.
- Without the kill switch, connect with WireGuard, quit FuzeVPN and leave the
  VPN on, block the address of the server in the router and browse for 5
  minutes: no page loads. Open FuzeVPN: the window says that the server no longer
  answers, the automatic reconnection starts by itself, and it succeeds within a
  minute once the address is allowed again. Repeat with the automatic
  reconnection off: nothing starts, and the window shows the connection again
  once the address is allowed.
- With the kill switch on and the protocol on automatic, connect, **Disconnect**,
  then choose another server whose address and Stealth entries are dropped at the
  router, and connect. The window shows the traffic as blocked and tries that
  server again every 5 minutes, never the first one. Allow them: it connects
  there by itself. Repeat with a **Disconnect** while blocked: nothing reconnects
  afterwards. Repeat with a server that the service refuses because it is full:
  the window stays blocked and asks for another one if the server left the list.
- Connected, once with each protocol, with the kill switch on and then off: drop
  the address of another server at the router, and its Stealth entries with
  Stealth, and choose that server. The window does not go back to the previous
  one and keeps trying the one chosen. Allow them: it connects there by itself.
  With the kill switch on, `tcpdump` on the physical interface shows nothing in
  clear.
- With OpenVPN chosen and the kill switch on, connected, change the address or
  the key of the server on the service and stop the old one: the window resumes
  once, then asks the service for the profile and connects. With the service out
  of reach and the same server stopped, then started again, it connects within
  about 10 minutes.
- Take the `utun` of a Stealth session down (`sudo ifconfig utunN down`): its
  engine is expected to stop after 15 seconds. Press **Disconnect** 15 to 17
  seconds after the command, while its relay may still be closing, and repeat
  several times: the session ends and macOS records no crash of the extension.

#### Ways out of a blocked window

With the kill switch on and `tcpdump` on the physical interface, which shows
nothing in clear during any of them:

- drop the address of the connected server at the router. Once the window says
  **Traffic blocked**, choose another server: it connects there with each
  protocol, and the session of `scutil --nc list` never disconnects. While an
  automatic attempt runs, the **Locations** page asks to wait and no server can
  be chosen: choose it once the attempt has ended;
- connected with AmneziaWG and automatic reconnection off, block the server on
  the router: about 4 minutes later the window shows the traffic as blocked.
  Choosing OpenVPN, then in a second run WireGuard, connects;
- automatic reconnection off, once with each protocol: drop the address of the
  connected server at the router, wait for **Traffic blocked** and choose
  another server. It connects there, and the session of `scutil --nc list`
  never disconnects;
- cut the Internet beyond the router, quit FuzeVPN and open it again:
  **Disconnect** can be used within a few seconds, before the account has
  loaded. Leave it 5 minutes, then restore the Internet: within 5 minutes the
  account loads and the VPN reconnects. With automatic reconnection off the
  account loads and **Try again** connects;
- while connected, choose OpenVPN instead of WireGuard, then the reverse, and
  connect with an OpenVPN certificate in its last 14 days: the session stays the
  same and traffic is blocked until the new tunnel is up;
- with the session blocked, quit FuzeVPN and open the copy of the DMG:
  **Try again** and the automatic attempts say to copy it to Applications, not
  only that the connection failed. Note the code of the application log if
  another text shows;
- with an account whose subscription has ended and a server that no longer
  answers, the window names the subscription and stops its attempts.

#### The FuzeVPN service while traffic is blocked

- The API relay, with the kill switch on and traffic blocked:
  - the application loads the account, the locations and the devices, and a
    request sent just after another one works too;
  - from Terminal, `lsof -nP -iTCP -sTCP:LISTEN` shows the port of the relay,
    and `curl -v --resolve api.fuzevpn.com:<port>:127.0.0.1
    https://api.fuzevpn.com:<port>/` is closed without an answer, as with
    `example.com` in both places. `tcpdump` on the physical interface shows no
    connection for them;
  - with 40 connections held open by `nc 127.0.0.1 <port>`, the application
    still loads the account;
  - with the first address of the API dropped by the router, the account loads
    within 10 seconds;
  - after a resolver of the network gave a wrong public address for
    `api.fuzevpn.com`, then the right one, **Try again** works at once.
- The resolvers of the names asked outside the tunnel (the API host while
  traffic is blocked), with `tcpdump -n port 53` on the physical interface: DHCP
  with a DNS server typed in System Settings asks the typed one; a manual
  address with a typed DNS server asks that one and no public one; `127.0.0.1`
  typed as the DNS server asks the one of the network.
- Connected with OpenVPN, with and without the kill switch, open the **Devices**
  page and change the server within the next ten seconds: the change starts
  within a few seconds. The application drops its kept API connections whenever
  the tunnel starts, stops or is suspended, as one opened through the old tunnel
  would hold the request for 20 s.
- Kill switch on, disconnected: open **My account**, close it, choose another
  server and click **Connect** within ten seconds, with WireGuard then OpenVPN.
  The enrollment is answered at once, and never ends after 20 s with the traffic
  left blocked. Then, blocked by a network cut, let the extension resume the
  tunnel by itself and open **Devices** at once: the list loads at the first
  attempt.
- Block the FuzeVPN API on the server or the router, then change the server,
  with and without the kill switch: connected with WireGuard, the previous
  server is connected again within about a minute; connected with OpenVPN, the
  tunnel never stops. With the VPN server itself blocked instead, a change from
  WireGuard reaches the new server.
- Connected with OpenVPN, change the server and, as soon as the window says that
  the access to the previous one is being withdrawn, cut the Internet access of
  the router for a minute: the tunnel then comes back by itself on the server
  where the account lists this Mac, with and without the kill switch.
- Connected with the kill switch on, end the session of the account on the
  server, then open **Devices**: the **Connection** page and a notification say
  that the session expired, and the tunnel stays. Choosing another server asks
  to sign in, and the tunnel still stays. Stop the VPN server: the traffic is
  blocked. **Sign in** with the e-mail address and password of the
  same account succeeds, nothing leaves in clear, and the connection starts.
  Repeat with OpenVPN, and with another account, which is asked to disconnect
  first. Repeat with the VPN server still stopped during the sign-in: the
  connection fails, and FuzeVPN connects by itself once the server is back.
  Repeat with WireGuard and OpenVPN, the VPN server stopped first and the
  session ended after the first failed attempt: **Try again** says that the
  session expired. Start the server again without signing in: the tunnel comes
  back by itself. Repeat with another server chosen as soon as the traffic is
  blocked, before any attempt: the tunnel comes back on the previous server.
  Repeat with **Automatic**, connected with WireGuard: once an attempt of
  Stealth failed, quit FuzeVPN and open it again before the session ends. The
  WireGuard tunnel comes back by itself too.
  Then restart the Mac with the router's Internet access cut and the session
  still ended, open FuzeVPN and wait for a failed attempt: once the access is
  back, the tunnel comes back without signing in.
- Connected with the kill switch off, stop the VPN server for ten minutes: the
  **Connection** page and the menu bar offer **Disconnect** between two
  attempts. Choose it, then start the server again: FuzeVPN stays disconnected.
  Repeat with OpenVPN as the chosen protocol, and choose another server during
  the outage: FuzeVPN connects there at its next attempt. In a last run, quit
  FuzeVPN and open it again during the outage: the account loads soon after the
  server is back.
- Kill switch on, WireGuard chosen by hand, connected: turn **Set time and date
  automatically** off, set the date back one day, then reconnect. The connection
  fails and the **Connection** page says that the date seems wrong, with the
  traffic still blocked. Set the date five years back and restart the
  application: the account check and the sign-in speak of the date, not of the
  Internet connection. Turn the automatic setting on again while blocked: note
  whether macOS corrects the clock and after how long. Repeat with split
  tunnelling on, where the answer may differ, and correct the known limitation
  with the result.

### 6. Split tunnelling and DNS

- The extension's own DNS questions go through the tunnel and their replies do
  not reach the system, with the kill switch on and off (except a reply later
  than its question waits, for example after a lost handshake, which `tcpdump`
  on the tunnel interface can show): the AmneziaWG check passes, handshake
  prompting starts a WireGuard handshake, and the listed split-tunnel names are
  learned for WireGuard, Stealth and OpenVPN: 16 names in less than two seconds,
  also when the first VPN DNS server does not answer, and no name is missing
  with 5 % of packets lost (`provider split_names_unanswered`). The unified log
  shows no `tap_wake_failed`, and `tcpdump` on the physical interface shows no
  question of the extension for a listed domain or a subdomain, also while the
  VPN resolvers do not answer.
- With split-tunnel domains, a connection applies the tunnel settings a second
  time once the listed names are learned. That second application sends nothing
  in clear, and cancelling during the lookup ends the attempt with
  `connection_cancelled`. It can break connections opened just before (on
  Apple's forums, thread 850873, about a quarter of those that send at that
  time): count them.
- With the kill switch and included domains, for WireGuard and OpenVPN: a loop
  of `curl --resolve <listed name>:443:<its real address>` started before the
  connection never shows that address in `tcpdump` on the physical interface,
  and other sites use the physical interface again as soon as the connection is
  announced, also when the VPN DNS servers do not answer.
- Included domains, for WireGuard, Stealth and OpenVPN (with and without **DNS
  protection**), kill switch on and off:
  - macOS accepts the route of `240.96.0.0/17` and sends its traffic into the
    tunnel (`netstat -rn -f inet`, `route -n get 240.96.0.1`). Without this,
    included names are unreachable, but nothing leaks;
  - `scutil --dns` shows a resolver for each listed domain, with the VPN DNS
    servers only, and none of the domains among the search domains;
  - `dscacheutil -q host -a name <subdomain>` and
    `dns-sd -G v4v6 <subdomain>` give addresses of that range and no IPv6
    address, also for a subdomain that is an alias (CNAME) and for one looked up
    just before connecting. (`dig` without `@<VPN DNS server>` asks the physical
    network.) A page, a download, `ping`, HTTP/3 and an SSH session work with a
    subdomain;
  - as an expected exception, `dns-sd -i en0 -G v4 <subdomain>` gives the real
    address, asked in clear to the resolver of `en0`, also with the kill switch.
    If it gives a substitute address instead, remove that exception from the
    protection guide;
  - `tcpdump` on the physical interface shows no packet to the real address of a
    subdomain, on the first connection either;
  - Chrome, Safari and Firefox open a subdomain without a local network
    permission prompt;
  - whether a virtual machine in NAT mode that uses the DNS of the Mac reaches a
    listed name and a subdomain (it probably does not);
  - after the VPN stops, or restarts without split tunnelling, the names work
    again within a minute;
  - an SSH session to a subdomain, and one to a host of a listed address range,
    survive a sleep and wake of the Mac and a reconnection of the same location.
    The extension keeps the substitute; whether macOS keeps a connection while
    the tunnel settings are replaced is not known.
- Firefox with its automatic encrypted DNS (`doh-rollout.mode` at 2 in
  `about:config`) and an included domain: connect, open a new subdomain every
  second and note, with `tcpdump` on the physical interface, how long the
  subdomains are reached outside the VPN and when `doh-rollout.mode` becomes 0.
  Repeat after a change of server, and with a slow handshake (a server far away
  or with packets lost).
- iCloud Private Relay, with an iCloud+ account and Private Relay on, and one
  included domain: open the domain and one of its subdomains in Safari. Note the
  public address that the site sees, whether Safari uses an address of
  `240.96.0.0/17`, and whether the VPN resolver receives the question. If
  Private Relay wins, the protection guide must say so. Answering
  `mask.icloud.com` and `mask-h2.icloud.com` with no address would turn it off,
  but for all the traffic of the Mac: that is a product decision.
- Include mode with address ranges and no domain, for WireGuard and for OpenVPN
  with each stored **DNS protection** value in a test fixture. With
  `tcpdump -n port 53` on the physical
  interface, looking up any name with `dscacheutil -q host -a name <name>` and
  opening it in Safari asks nothing there while the VPN DNS servers answer.
- Include mode with an IPv6 range and a server without IPv6: the window says
  that the IPv6 ranges stay blocked, also after the application is quit and
  opened again and after a reconnection.
- Excluded domains: the first connection to a new subdomain already uses the
  physical interface, also when its answer is too long for UDP, the answer is
  not delayed by more than a second, a fifth new subdomain within five minutes
  stays in the VPN, and the connections that a change of routes resets are
  counted, those of other applications included (a download, an SSH session, a
  video call), with the time the settings take to apply. After a sleep, or a
  change of location, the subdomains opened before change the settings no more.
- Excluded domains: with a subdomain that is an alias (CNAME) whose TTL is longer
  than that of its address, run `dns-sd -G v4 <subdomain>` again after the TTL of
  the alias, with `tcpdump` on the `utun` of the tunnel. macOS is expected to ask
  for the target by itself until that TTL plus a quarter and two seconds, 15
  seconds at least, and not later. A new address received in that time gets its
  excluded route.
- A Mac with two interfaces on two private networks, **Local network access**
  on: which of the two networks answers in standby and in the tunnel, and
  whether a range typed in the exclusions changes it. Only the network of the
  primary interface is expected to.
- The diagnostic with only listed ranges and domains in the VPN (include mode),
  in WireGuard and in OpenVPN, with each stored **DNS protection** value in a
  test fixture. The default
  route and DNS checks are "not run" or passed, never failed. Compare with
  `scutil --dns`, and with `show State:/Network/Global/DNS` typed in `scutil`:
  it is not known whether macOS lists the resolvers of the tunnel there in this
  mode.
- The diagnostic before the system extension is approved, and with the on-demand
  rule turned off while the kill switch is on (`network_extension` in the
  document, and a failed kill switch check).

### 7. Changes of network and sleep

Unless said otherwise, with the application quit.

- With WireGuard, AmneziaWG, Stealth (raw and XHTTP entries) and OpenVPN: turn
  Wi-Fi off and on, undock, switch to a tethered iPhone, move between two SSIDs,
  change the address by hand in System Settings, renew the DHCP lease on a
  router set to another range, wake on another network. Traffic comes back
  within a few seconds each time, also when OpenVPN 3 Core was already
  reconnecting. With Stealth the unified log shows `stealth path_changed` for
  each reported change and each wake, and no run of `xray_bind_failed`: an entry
  socket opened while no physical interface was known never enters the tunnel. A
  DHCP renewal that keeps the address, and a day on an IPv6 network, show no
  `stealth path_changed`.
- A sleep of a few minutes, then of a night, with the application open and
  connected, with WireGuard, AmneziaWG, Stealth and OpenVPN: the duration shown
  by the window goes on after the wake, without a passage through "connecting",
  and pages load within a few seconds. If the tunnel is lost, the window
  reconnects it. After more than 3 minutes of sleep, measure the time from the
  wake to the first page with WireGuard, AmneziaWG and Stealth: it is that of a
  handshake, not the 15 seconds after which the device gives a session up.
- In a debug build that logs `connectedDate` with its decimals, during one
  session: two loads of the configurations give dates less than 2 seconds
  apart, and `loadFromPreferences` does not change the date of an object.
  Published pseudocode of iOS shows both; nothing was measured on macOS. Then
  let the Mac sleep for a few minutes: an object loaded before and one loaded
  after may differ by the whole sleep. **Disconnect** must work at the first
  click each time, without `connection_cancelled`.
- An OpenVPN session outlives its network: Wi-Fi off for 10 s, 45 s and 10 min,
  then the Internet access cut at the router for 5 min with Wi-Fi still on, each
  with and without the kill switch, with the application closed, then open with
  **OpenVPN** chosen and automatic reconnection on. The extension keeps the
  session, nothing leaves in clear, and traffic resumes when the network
  returns. With the application open and no kill switch, the window says
  meanwhile that the server does not answer, and no connection attempt appears
  in the unified log.
- A reconnection of OpenVPN that receives the same settings does not apply them
  again: an SSH session and a download in progress survive a change of Wi-Fi
  network and a short sleep, without the kill switch and with it. macOS is
  reported to break connections that send while a tunnel with `enforceRoutes`
  changes its settings, even to the same ones.
- While OpenVPN reconnects, a page opened in Safari loads as soon as the tunnel
  is back, without a second attempt: no packet read meanwhile is lost. After a
  change from OpenVPN to WireGuard, one batch of packets can be lost, since
  macOS does not let an extension cancel a read.
- Without the kill switch, on a network that blocks UDP, connect with WireGuard
  and with AmneziaWG: note how long no page loads before the error, 8 seconds
  for each address of the server at most, and that pages load again at once
  after it. With OpenVPN, pages go on loading during the attempt.
- A physical network without IPv4, from another Mac with Internet Sharing and
  **Create NAT64 Network**: plain WireGuard, AmneziaWG and Stealth connect, with
  the kill switch on and off, and `tcpdump` shows the server behind the NAT64
  prefix. Check that `NWPathMonitor` in the extension reports no IPv4 there,
  also in standby; if macOS runs its own translation (CLAT) it reports IPv4, and
  the server must then be reached by its IPv4 address. On a network with both
  families, nothing asks for `ipv4only.arpa`.
- Connected to a server given by an IPv4 address, move to a Wi-Fi network that
  has IPv6 only, without NAT64, and load pages for 5 minutes with the
  application open: the window leaves **Connected** after about 4 minutes.
- Stealth on a network without IPv6, with a server whose entries have an IPv6
  address and the raw entry blocked at the router: each IPv6 attempt ends at
  once (`stealth start_failed network` in the unified log) instead of after 8
  seconds. Also on a home network where a hub announces a local IPv6 prefix (an
  address in `fd00::/8` on the Mac) without Internet access over IPv6. On a
  network with IPv6, no such line appears and an IPv6 entry connects.
- On a Mac whose Internet access is a PPPoE service, note the names and the types
  that `NWPathMonitor` gives in `availableInterfaces`, in order, and whether the
  Ethernet interface under `ppp0` is listed without an IPv4 address. If it is
  not, a first connection with the kill switch on succeeds with WireGuard,
  Stealth and OpenVPN. If it is, Stealth and OpenVPN fail as the known
  limitations say: the choice of the interface then needs a correction.
- During an OpenVPN session, set the date of the Mac back by 3 hours, then change
  Wi-Fi network: traffic resumes within a few seconds. The traffic counters,
  frozen since the change of date, move again at the latest once the clock has
  caught up.
- With Stealth and a raw entry, while connected, drop the packets of the
  established entry connection with a `pf` rule, without a reset and without a
  change of interface. macOS closes it after about 75 seconds without an answer
  and pages load again, with the application open and closed. An Internet access
  cut at the router for about 30 seconds, with Wi-Fi still on, keeps the same
  connection. Wi-Fi turned off closes it at once (`stealth path_changed`), and
  another one opens when the network is back. If the delay differs, correct
  **Frozen Stealth connection** in the known limitations.

### 8. Two macOS accounts

Two accounts, A and B, with FuzeVPN open in both and fast user switching, first
with the kill switch, then without:

- A connects, then B disconnects: A's FuzeVPN, in the background, does not
  reconnect for 5 minutes, nor after a sleep and wake, nor when A comes back;
- B connects while A's window stays in the background: A's window does not
  replace the session, also after a wake. Back in A, it says within about 20
  seconds that another account connected, and shows no server. It says **VPN
  connected**, never **Protected**, and the menu bar icon has no green badge;
- B opens FuzeVPN while A's session waits blocked (server unreachable): it is
  shown blocked, nothing reconnects it, and **Disconnect**, then **Connect**,
  work;
- with the kill switch on in B's account, first on then off in A's, B connects
  over A's running session, several times: each attempt ends connected as B's,
  and **Disconnect** works;
- the same, but B presses **Cancel** within the next two seconds, several times:
  when traffic stays blocked, one **Disconnect** brings it back, in B's window
  as in A's;
- A connects with a domain in the split tunnelling list, then disconnects. From
  B, a standard account, look for that domain in `scutil --nc show FuzeVPN` and
  in `/Library/Preferences/com.apple.networkextension.plist`, before and after
  the **Disconnect**. If B can read it, say so in the known limitations (multiple
  users), and have the **Disconnect** remove the list from the configuration;
- whether B sees the configuration that A saved, and whether the changes made by
  B reach A's application as notifications (`NEVPNConfigurationChange`,
  `NEVPNStatusDidChange`);
- which stop reason the session gets at the switch and at B's login, if any. If
  it is a user stop, A's window must be reconnected by hand;
- B turns A's session off in System Settings while only A's FuzeVPN runs: it
  stays off;
- B signs out of FuzeVPN while A's session runs: the session stays, and no
  message announces its end;
- a logout with the kill switch on restores the session for the next account;
- A uninstalls the network extension, then B connects with the kill switch and
  the Mac restarts without network: A opens FuzeVPN, which says within about 20
  seconds that the VPN was connected from another account and that its protection
  cannot be confirmed. The rule stays on
  (`scutil --nc show FuzeVPN`), and B's session comes back with the network;
- the same state, with a debug build whose saves fail: a **Disconnect**
  by A, then the network again, without a user switch. The session of B that
  on-demand starts is ended within a few seconds. After a user switch to B, who
  connects, B's session stays. Again without a user switch, but with B logged in
  through Screen Sharing on a desktop of its own: note whether the session that B
  connects there is ended, as the known limitations say.

### 9. Protocols and account against the real service

Connect with each protocol to production servers:

- plain WireGuard through amneziawg-go with no obfuscation, AmneziaWG and
  Stealth;
- OpenVPN, including the vcpkg build of its dependencies and acceptance of the
  `CN=FuzeVPN macOS` certificate request. Every production server must negotiate
  one of the `ciphers` of its activation: `openvpn_profile_crypto_failed` means
  that it pushed another one, `openvpn_profile_rejected` that the list has no
  AEAD cipher. A device that the server refuses after the secure session is set
  up must end with `openvpn_auth_failed`, and the diagnostic of a failed attempt
  must hold an OpenVPN `connection_attempt_snapshot` event.

Check the MTU of plain WireGuard, that of the physical interface less 80,
between 1280 and 1420 (Stealth keeps 1420, since its WireGuard packets stay on
the Mac). With `networksetup -setMTU <port> 1400`, `ifconfig` shows 1320 on the
tunnel, and a large download over HTTPS shows no fragment in `tcpdump` on the
physical interface. A smaller limit further along the path, or a move to a
smaller interface while connected, is not detected, as on Windows.

No other process disturbs Stealth: while connected, find the port of the relay
(`sudo lsof -nP -iUDP@127.0.0.1`) and send to it from a standard account, in
`bash`, each time from another port
(`while :; do echo x > /dev/udp/127.0.0.1/<port>; done`). A download through the
tunnel goes on at the same speed.

With WireGuard and the kill switch:

- remove this Mac from the account with another client. Traffic stays blocked,
  the automatic reconnection ends by saying that the device was removed, and
  **Try again** connects without opening the block;
- connect to another server and cancel at once, several times, then connect to
  the previous one: it connects, and the **Devices** page names the server in
  use;
- sign out, sign in again and choose another server: it connects, and the
  account still lists this Mac once;
- with **Connect on startup**, quit, remove this Mac with another client, then
  open FuzeVPN: it is not added again, and the window says that it was removed;
- remove this Mac in **Devices** while it connects, and sign out while it
  connects to a server that does not answer: both end within seconds, and the
  account no longer lists the removed Mac. Repeat the sign-out while macOS asks
  for permission to add VPN configurations: it must end before the answer, and
  an accepted request must start no tunnel;
- with the account at its device limit, connect, then remove another device:
  **Try again** connects, and nothing leaves in clear.

With AmneziaWG chosen by hand, with and without the kill switch:

- connect once with OpenVPN, disconnect, choose AmneziaWG and connect to the
  same server, then change to another one, from the running tunnel and again
  disconnected: it connects at the first attempt, and no traffic leaves in clear
  while the OpenVPN profile is withdrawn;
- change the server and cancel at once, several times, then connect to the
  previous server and to the new one: both connect;
- stop the VPN server, choose another one that is stopped too and wait for a
  failed attempt, then start that one: FuzeVPN connects there by itself;
- remove this Mac from the account, connect, cancel at once, then connect to
  another server: it connects, and the account lists this Mac once;
- remove this Mac in **Devices**, then connect: the tunnel stays up during the
  first minute, without a reconnection. With a second macOS account connected
  meanwhile, FuzeVPN open in the first one does not stop it.

With OpenVPN chosen by hand and this Mac on a server that becomes full, if the
service can produce that state: the server leaves the list, FuzeVPN keeps it
selected after a restart, and connects to it. That the service still accepts its
own devices there has only been read in the code.

With two FuzeVPN accounts, for each protocol: connect with the first,
disconnect, sign out, do the same with the second, then sign in with the first
again and connect. Each account lists this Mac once, also after several turns,
and OpenVPN connects without a new certificate. **Sign out and forget this
device** with the second leaves the first one able to connect. The Keychain
operations of a change of account, interrupted ones included, have only been
checked with a dictionary in their place.

### 10. Window, menus and notifications

#### Launch and removal

- Start hidden: `open -a FuzeVPN --args --minimized`, then a real login with
  **Open FuzeVPN at login** on. The menu bar icon appears within a few seconds,
  no window and no Dock icon show, also after 10 seconds, and the launch
  connection starts. Opening the window from the menu bar then shows a complete
  interface.
- Start hidden at a real login with the menu bar icon turned off in the settings,
  while typing in another application: the window then opens by itself. Note
  whether it takes the keyboard on macOS 14 and the current version, as it does
  on macOS 13. If that disturbs, only the openings asked for by the user should
  activate the application over the others.
- With the launch connection on and the kill switch off, drop the address of the
  server at the router, and its Stealth entries with Automatic or Stealth, and
  open FuzeVPN: the connection fails, and the window tries again by itself until
  they are allowed. With a server chosen while disconnected, which does not hold
  this Mac yet and has left the list since, it asks for another one and does not
  try again.
- With the launch connection on, open FuzeVPN right after a login, while macOS is
  still busy: if the window first says that the state of the VPN cannot be read,
  it reads it again for up to about 5 minutes and connects as soon as it can.
  After that, only the button reads it again. Note whether the button flickers at
  each read.
- Open FuzeVPN from the DMG, signed in, then without an account: the window, or
  the sign-in window over it, asks to quit and to copy it to Applications before
  any connection, and the red button asks to quit. With that
  copy still running, open `/Applications/FuzeVPN.app` from the Finder: check
  whether macOS starts a second process or brings the first one back. After
  quitting, the installed copy opens and connects.
- Uninstall the network extension from the settings, then quit and open FuzeVPN
  again, with the launch connection on: macOS asks for nothing, the window shows
  **Disconnected** and FuzeVPN no longer opens at login. A **Connect** installs
  the extension again.
- Refuse to allow the extension at a first connection: the settings still offer
  the removal, which ends in the **Disconnected** state. Then allow the
  extension in System Settings if macOS still lists it: the window stays
  disconnected. **Connect** works, asking for the approval again if macOS has
  none, and after quitting and opening FuzeVPN again the kill switch and the
  protection are as they were left.
- The same removal with the administrator's authorization refused: the window
  says that the configuration is gone and that macOS kept the extension, and a
  second try removes it. On a Mac where the extension was never approved, the
  removal succeeds; note the code in the unified log
  (`network extension deactivation failed`) if it does not. Note too when macOS
  answers that it finishes at the next restart.
- On a Mac with a configuration profile that forbids the extension and its
  approval by the user, a connection fails with `extension_blocked_by_policy`;
  note the code of the unified log (`network extension activation failed`) if
  another text shows.
- Turn FuzeVPN off in **System Settings → General → Login Items**, then on in
  its settings: the pane opens, the window asks for the approval, and the switch
  turns on by itself once FuzeVPN is allowed and active again.
- Kill switch and **IPv4 only** off, make a connection fail (a blocked server),
  then open the diagnostic before any other connection: its native entries
  include `connect_failed` of that attempt.

#### Window and menu bar

- Close the window in full screen (red button, Cmd+W), also while it enters or
  leaves full screen: it leaves full screen, then hides, and no black Space
  remains. Opened again during that animation, it stays.
- Close the window with the red button, bring a browser that fills the screen to
  the front, then choose **Open FuzeVPN**, **Settings** and **Quit FuzeVPN** in
  the menu of the icon, ten times each, on macOS 13, 14 and the current version.
  The window comes in front of the browser and takes the keyboard, with the
  confirmation of **Quit FuzeVPN** visible. Note each time that it stays behind,
  and whether the Dock icon then asks for attention. The same with the browser in
  full screen.
- The shortcuts Cmd+1, Cmd+2, Cmd+, and Cmd+F work as soon as the window opens
  and after a click in the sidebar, but not behind a dialog. Cmd+, acts once,
  not a second time through the application menu. **Settings…** in that menu
  opens the settings, also from another application's Space or with the window
  minimized. While a dialog is open, it only brings the window forward.
- On a MacBook with a notch, fill the menu bar until the FuzeVPN icon disappears
  behind it, then close the window: opening FuzeVPN from Applications or
  Spotlight shows it again. Note the frame and the `occlusionState` of
  `statusItem.button?.window` in that state, with an automatically hidden menu
  bar and over a full-screen application: if they tell the first case from the
  two others, the red button can ask to quit instead of hiding the window.
- On macOS 26 and later, turn the FuzeVPN icon off in **System Settings → Menu
  Bar** while FuzeVPN runs, then open FuzeVPN with the icon already off: once
  normally, once hidden at a login. Note `statusItem.isVisible` each time, with
  the frame and the `occlusionState` as above. If `isVisible` is false, the
  window must stay within reach, as when the icon is hidden in the settings of
  FuzeVPN. If it stays true, the red button hides the window to no icon, and
  opening FuzeVPN again shows it: the known behaviour behind a notch.
- Connected, on the connection page, hide the window, minimize it, then cover it
  with another window: in Activity Monitor, the CPU time and the idle wake ups of
  FuzeVPN drop each time. When the window comes back, the duration and the
  counters are right at once and keep moving, also after the display slept and
  after a change of Space.
- With a development build, which `heap` can read, count the sessions that macOS
  keeps in the application (`heap <pid> | grep NETunnelProviderSession`) before
  and after 20 connections and disconnections, then after a day with the
  application open. Each read of
  the VPN configurations may leave one behind, and each change of the settings
  causes two reads. If the number grows with each connection, have
  `TunnelController` give its state to `VpnActivityObserver` instead of a second
  read.
- In the Finder, open `~/Library/Containers`, then the folder of FuzeVPN, and the
  `com.fuzevpn.app` folder under its `Data/Library/Application Support`: their
  name ends like the one of an application. If the Finder shows one of them as an
  application, say in the [diagnostics guide](diagnostics.md) and in
  [Removal](distribution.md#removal) to use **Show Package Contents** or the
  Terminal. The identifier itself does not change.
- Notifications: turn the switch off and on before any connection, and macOS
  asks for the permission. Refused, the switch stays off with the way to allow
  them; the next try opens **System Settings → Notifications**, on FuzeVPN if
  macOS accepts its identifier there, and the switch turns on by itself once
  they are allowed. Connect, then **Disconnect**: **VPN connected** leaves
  Notification Center. After an unexpected end, its notification stays there.
  With the menu bar icon hidden in the settings and the notifications on, a
  connection still shows its notification.

#### Languages and accessibility

- Choose another language in FuzeVPN: every menu of the menu bar changes at
  once, except the full screen item and what macOS adds, and each item still
  acts in the email field (undo, copy, paste, delete, select all). With macOS in
  French, then in Arabic, the window opens (`MainMenu.xib` is only in
  `Base.lproj`), the About window and the full screen item are in that language,
  and the window buttons are on the right in Arabic. **System Settings → General
  → Language & Region → Applications** offers the languages of FuzeVPN, and the
  interface follows the one chosen there.
- With Catalan, Spanish and English as the preferred languages, in this order:
  the window, the menu of the icon, the notifications and the page that ends a
  sign-in in the browser are in Spanish. The language button of the sign-in
  window changes them at once.
- In the split tunnelling settings, `bücher.example` is added and shown as
  typed, and `example.com` pasted with an invisible character (U+200B) is added
  as `example.com` (the signed application may load
  `/usr/lib/libicucore.A.dylib`).
- **Increase contrast** and **Reduce motion** in the accessibility settings of
  macOS change the open window and its dialogs at once, and apply at the next
  launch. With **Reduce motion**, the side menu of a narrow window, the dialogs
  and the menus appear without sliding or fading.
- With VoiceOver: the account button, the language list and **Uninstall network
  extension** are elements of their own, no page or settings card can be
  pressed, and a server row is read once.

### 11. Release

- The darwin Flutter artifacts are pinned for both architectures
  ([development guide](development.md#darwin-flutter-artifacts)). The Intel
  values have not run on an Intel Mac yet; the first bootstrap there checks
  them.
- Sign with Developer ID, notarize, staple, and install from the DMG on a clean
  Mac.
- `tools/build-macos.sh --signed` with the expired and the renewed certificate
  in the keychain: codesign accepts the SHA-1 it is given, and `codesign -dvv`
  shows the same certificate for the application, the extension, each framework
  and the DMG.
- `tools/sign-macos.sh`, which the release workflow uses, signed two builds that
  Apple notarized, but no Mac has started them. Compare it with a build signed
  by Xcode:

  ```sh
  tools/build-macos.sh --unsigned --no-dmg
  tools/sign-macos.sh "dist/macos/$version" --team <Team ID> \
    --app-profile <application>.provisionprofile \
    --tunnel-profile <extension>.provisionprofile
  codesign -d --entitlements - --xml "dist/macos/$version/FuzeVPN.app"
  ```

  The entitlements of the application and of the extension are those of
  `tools/build-macos.sh --signed`, the application starts from `/Applications`,
  and macOS activates its extension and starts a tunnel. A missing entitlement
  shows as a refusal of `amfid` or `sysextd` in the unified log.
- `tools/notarize-macos.sh`: stop it with Ctrl-C while it waits for the
  application, then run it with `--resume <submission ID>`. It submits only the
  DMG. Do the same while it waits for the DMG: it submits nothing, and `stapler`
  accepts both.
- The release workflow: the logs of its build job show no secret. Its **Sign,
  notarize and staple** job was approved by hand in both runs.

## Decisions that depend on the FuzeVPN API

| Topic | Current behaviour |
| --- | --- |
| Browser sign-in client | The Windows client identifier `fuzevpn-windows` is reused. Build with `--dart-define=FUZEVPN_BROWSER_CLIENT_ID=<id>` once a macOS client is registered. |
| Diagnostics upload | Disabled on macOS until `/v1/diagnostics` accepts `platform: macos`. Local diagnostics and exports work. |
| Updates | No in-app updater. The application opens the releases page; `FUZEVPN_RELEASES_URL` defaults to `https://github.com/FuzeVPN/macos-app/releases`, which must be confirmed. A Sparkle-based updater is a possible follow-up. |
| Device name | `FuzeVPN <version> -- macOS <major>.<minor>`, in the Windows format. |
| OpenVPN certificate request | Subject `CN=FuzeVPN macOS`, P-256 key generated in the application. |

## Known differences from Windows

- While traffic is blocked, the application reaches the FuzeVPN API through a
  loopback relay that asks for a secret token and for the name of the API
  host. Windows limits that exception to the interface process instead.
- With the kill switch and a split tunnel in either mode, protection is
  route-based (`includeAllNetworks` ignores the tunnel's routes). While the
  extension itself is not running, traffic can leave outside the tunnel: the
  listed ranges and domains in include mode, all other traffic in exclude mode.
  On-demand normally starts it again, which Apple does not guarantee. Without
  split tunnelling, what macOS does meanwhile is not measured yet.
- AmneziaWG checks the tunnel by asking its DNS resolvers a fixed question.
  At most two requests overlap. A valid reply ends the check and cancels
  any pending request. Windows also accepts an HTTPS request to the API,
  which on macOS would need a provider socket inside its own tunnel.
- OpenVPN uses only the AEAD ciphers that the activation lists: they are the
  only ones announced to the server, and another pushed cipher ends the
  attempt. On Windows, OpenVPN 3 Core ignores the list.
- A new key made to renew an OpenVPN certificate leaves the current one able to
  resume the tunnel until the renewed one connects. The Windows client
  gives that resume up as soon as the key exists.
- The texts that exist only on macOS have not been reviewed by native speakers.
- Diagnostic reports keep the v1 schema, so the macOS timeline is stored
  under its `windows` fragment.
- Logging out or shutting down never waits for the VPN: the system
  extension outlives the application, and an interrupted Disconnect is
  finished afterwards.

See also the [network protection limitations](network-protection.md#known-limitations).
