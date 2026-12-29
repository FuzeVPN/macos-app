# Diagnostics and bug reports

FuzeVPN for macOS keeps the local operation traces and the complete local
diagnostic of the Windows client. These are separate from account
authentication and VPN connection actions. **Diagnostic reports are never
uploaded from macOS**: the FuzeVPN report API accepts the Windows, Android and
browser clients only, so the macOS client collects reports locally, lets the
user copy them, and binds no diagnostics session to the account
(`PlatformFeatures.diagnosticReports` is false).

## Local trace

The application trace records timestamps and bounded identifiers for areas,
events and result codes: startup, local storage, session recovery, native
observations, HTTPS requests (native resolution, each TCP and TLS attempt,
request, response, body and JSON decoding, with correlated identifiers and
durations) and network extension operations. A failure of the network extension
or of the Keychain keeps its exact code, its step (`stage`) and the error number
of macOS (`os_error`). The trace never records tokens, keys, tunnel
configurations, raw API bodies or addresses.

Its words are a closed list, `DiagnosticTraceVocabulary`, that the writer and
the reader of the trace share: the reader rejects any other line. A test walks
over every call that writes the trace, and over the failures of the Swift
sources, so a new word is added to that list first. The only free value is
`server_request_id`, the support reference of an AmneziaWG server failure: it
stays in the trace file and is left out of the diagnostic.

| Trace | Location |
| --- | --- |
| Application trace | `~/Library/Containers/com.fuzevpn.mac/Data/Library/Logs/FuzeVPN/diagnostic.log` (the application is sandboxed; `~/Library/Logs/FuzeVPN/` inside its container), private to the account, rotated at a bounded size |
| Native trace mirror | `~/Library/Containers/com.fuzevpn.mac/Data/Library/Application Support/FuzeVPN/native_diagnostic.log` (0600) |
| Network extension trace | inside the extension's root-only container; the application reads its tail through the `session.trace` request and keeps the mirror above, so a diagnostic still works when the extension is down. The mirror is refreshed when a diagnostic is collected, when a session comes up and before the application stops one, a failed connection included |
| Pending diagnostics store | `~/Library/Containers/com.fuzevpn.mac/Data/Library/Application Support/FuzeVPN/DiagnosticsPending/`, AES-GCM encrypted with a key kept in the Keychain |

The native trace keeps at most 64 KiB and 128 events, in a closed vocabulary,
`NativeTraceVocabulary` (`macos/Shared/TunnelIPC.swift`): free text, paths and
addresses cannot enter it. The extension that writes the trace and the
application that reads it compile the same list, and a test checks that Dart
accepts all of it and that every call of the extension uses a listed word. It
holds the words of the Windows native trace and those of macOS alone:

- `start_refused`: a start without the application that the extension refused,
  with its code (`stopped_outside_app`, `start_requires_app`);
- `restore_started`: a connection that the extension restores by itself;
- `standby_failed`: macOS did not apply the blocking settings;
- `domain_routes_failed`: the routes of a split-tunnel domain were not applied;
- `engine_stopped`: the VPN engine ended by itself.

A failure (`native_error`) has its code and, when known, its step (`stage`).
A code outside the list is written `unknown_error`; the event is kept.
The first line of a mirror that lacks older events is `truncated`. The
application receives the trace from a running session only: the refusals of a
session that never started appear once a later one runs.
After an interrupted write the extension drops the unfinished line and marks
the trace as truncated. In `windows.support.collection.native_log`, `status`
describes the file read and `refresh` records the result of asking the running
extension for a new copy. `origin` is `live` after a successful refresh, `cache`
when the previous mirror supplied the events, or `none` when no file could be
read. `age_ms` is the age of the mirror at collection when the clock permits
that calculation. Individual events have their own timestamps.

Domain names and addresses of split tunnelling are never logged, only counts.

## Complete diagnostic

**Diagnostics → Diagnostic** runs the available checks, reads the current
session's application trace, collects the sanitized native trace and asks the
running network extension for a session snapshot (phase, owner, kill switch,
engine state). It prepares one complete document with the checks, the state
of the network extension, traffic counters and technical logs.
`network_extension` is known without a session, nor any connection attempt:
whether macOS waits for an approval or a restart, or the last installation
error, and whether the VPN configuration is saved, its on-demand rule armed, or
FuzeVPN was stopped outside the application. The document is
tagged `platform: macos` and `os_family: macos`, also when a VPN operation is in
progress. The last error it names is at most one hour old; during a long outage,
each attempt that fails renews it. Signing out, or an expired session, forgets
the errors and events kept in memory, so the document of an account never
carries those of the previous one. A saved session refused at launch, before its
account was known, counts as another account for whoever signs in next.

The timeline takes up to 1,024 application events from the current process.
Sign-in and sign-out reset its starting position. Verifying the saved session
does not, unless a sign-in was attempted before: the events of the launch or of
an outage, the displayed document and a running collection belong to that same
account. The current and rotated files stay on disk for local troubleshooting.
They lack an account boundary and are excluded from the copy. An asynchronous
request keeps the session that started it even when its response arrives after
another sign-in.

On macOS the extension records a private monotonic timestamp and a per-event
digest tied to the boot and the macOS user who owned the session at the time.
The runner resets its lower bound at launch and each sign-in or sign-out.
It checks each event against this bound and its own macOS user, even after
the extension reloads an older file or the wall clock changes. A diagnostic
can include a cached failure from the same desktop on the first attempt.
Events from another desktop stay out of the copy even when the current
desktop has since taken over the tunnel. Older lines without this marker and
lines whose owner or session boundary is uncertain are also excluded.
The boot UUID, user ID and private marker stay out of the document.
Changing accounts also clears the displayed document and its copy action.

The results show the UTC time of the native checks. The notes describe the
protection observed then. The displayed age updates every second while the
check is on screen and catches up when the window becomes visible again.
Each measurement has its own clock reading. If the year was outside 2000–2099
at measurement, its time and derived age stay hidden even after a clock
correction. The copy keeps the ages supplied at collection.

If the UTC year is outside 2000–2099 at collection, the copy has
`status: unreliable_clock`, `clock_unreliable: true` and `collected_at: null`.
It retains the available environment, events with relative times and any
recent error, including during a VPN operation. It stays local and is
ineligible for delivery.

The complete document appears inline; **Copy** places it on the clipboard, so
that it can be attached to a support request. That copy stays on this Mac:
Universal Clipboard does not offer it to the other devices of the Apple
account. Text selected in the document and copied with Command-C is an ordinary
copy. The application opens and saves no file of the user, and has no
entitlement for it.

The **Send** action of the Windows client is not offered: the application says
that reports cannot be sent from macOS yet. Collection works with or without an
account. During a VPN operation, checks that cannot run safely are marked as
unavailable while the passive evidence is still collected. A missing,
unreadable or timed-out source is identified in the document and does not erase
the other sources.

Collecting never starts, stops or repairs the VPN, and never activates the
network extension.

The local setting appears in `snapshot.local_kill_switch_requested`.
`snapshot.kill_switch_requested` and the measured protocol describe the
running session, which can belong to another macOS user. The extension
compares the live engine owner with the desktop requesting the diagnostic.
The report records `owned_by_another_user` when known. Session byte counters
require both a stable live owner and a matching saved configuration. The
shared trace and its mirror omit byte counters because their events can span
multiple desktops.

Some checks depend on the settings:

- `tunnel_connection` fails when a tunnel is up but its server no longer
  answers, and is unknown until the first handshake is observed.
  The WireGuard family omits `handshake_age_ms` if the clock has moved
  behind the last handshake or the age exceeds seven days.
- During a confirmed full block, the extension's relay may still answer
  requests to the FuzeVPN API. The report can show `api_reachability` as
  `passed` while `connectivity` is `skipped`. It reports the state as
  `degraded` even if the window has yet to notice the change.
- A successful HTTP status can accompany an unreadable API response. The
  panel retains the status and reports the decoding error or a response
  that exceeded the size limit (`response_too_large`). Only HTTP 4xx
  and 5xx statuses are described as HTTP errors.
- `kill_switch` requires the on-demand rule and a routing mode that matches
  the plan macOS acknowledged for the current phase. A request still pending,
  refused or timed out cannot confirm protection. The extension omits
  `traffic_blocked` while that evidence is unavailable. It reports a full
  block only in standby with a confirmed kill switch and no direct routes.
  An older extension can remain active after an update. Without explicit
  confirmation of the applied plan, the app discards its blocking claim
  and treats positive kill switch and tunnel configuration checks as unknown.
  These checks describe the accepted settings. They do not measure traffic.
- With only the listed ranges and domains in the VPN (include mode), the
  default route and the resolvers of the Mac are rightly those of the physical
  network: the route and DNS checks are then `skipped`, not failed.
- `tunnel_configuration` fails if a component fails. It remains `unknown`
  when the application lacks a required observation, including the primary
  route or resolver list for a full tunnel.

### Report vocabulary

The checks use the version-1 support vocabulary of the Windows client, so that
support reads both the same way. The application and native entries keep the
exact words of the two local traces, because this document is never uploaded;
Windows converts them to the version-1 words before sending.

- AmneziaWG shares the WireGuard channel and is reported with the protocol
  `unknown`; its `amneziawg` trace entries stay local.
- Stealth uses the `wireguard` area and protocol. Entry credentials, REALITY
  keys and XHTTP paths are never included.
- WireGuard candidate counts, handshake details, per-attempt counters and
  timings stay local; a failed final candidate gives a `connect_failed` event
  with the stage and overall timing.
- Each OpenVPN attempt gives a `connection_attempt_snapshot` event, as on
  Windows: the stage reached, the last event of OpenVPN 3 Core, the first and
  the last error, the reconnections and the time taken. A connection refused
  by the server ends with `openvpn_auth_failed`, one that the server closes or
  interrupts for its own restart with `openvpn_client_halted`.
- Uncaught Dart errors are recorded by category only (area `app`, event
  `uncaught_error`), without message or stack.
- The Windows native event `config_removal_failed` (area `wireguard`) has no
  counterpart in the macOS trace, and reports do not carry it until the
  backend's closed vocabulary accepts it.
- The macOS-only codes (`extension_approval_required`,
  `extension_restart_required`, `extension_install_failed`,
  `extension_blocked_by_policy`, `extension_uninstall_failed`,
  `application_location_required`, `vpn_permission_denied`), the steps of a
  macOS failure (`vpn_configuration`, `session_start`, `keychain`…) and
  `os_error`, which replaces the Windows `windows_error`, appear in the
  local document only, like the macOS words of the native trace and
  `network_extension`.
- Before `PlatformFeatures.diagnosticReports` is turned on for macOS, the
  pending diagnostics store needs native tests of its own: encoding, limits and
  purge, lock, damaged file and missing key. Until then it runs nothing: its
  purges start with the first session bound to an account.

## System logs

The application and the extension also write to the unified log, without
secrets or addresses, under the subsystems `com.fuzevpn.mac` and
`com.fuzevpn.mac.tunnel`:

```sh
log show --last 30m --info --predicate 'subsystem BEGINSWITH "com.fuzevpn.mac"'
log stream --info --predicate 'subsystem == "com.fuzevpn.mac.tunnel"'
```

System extension and VPN configuration events come from macOS itself:

```sh
systemextensionsctl list
scutil --nc list
log show --last 30m --predicate 'subsystem == "com.apple.sx" OR process == "nesessionmanager"'
```

## Safe bug reports

Reproduce with a test account when possible. Before sharing a diagnostic or a
log excerpt, check it for account identifiers, IP addresses and anything
personal. Never attach VPN profiles, private keys, Keychain exports or the
restore record. Report security problems privately as described in
[SECURITY.md](../SECURITY.md).
