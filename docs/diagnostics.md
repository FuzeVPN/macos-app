# Diagnostics and bug reports

FuzeVPN for macOS keeps the local operation traces and the complete local
diagnostic of the Windows client. These are separate from account
authentication and VPN connection actions. **Diagnostic reports are never
uploaded from macOS**: the FuzeVPN report API accepts the Windows, Android and
browser clients only, so the macOS client collects and exports reports
locally and binds no diagnostics session to the account
(`PlatformFeatures.diagnosticReports` is false).

## Local trace

The application trace records timestamps and bounded identifiers for areas,
events and result codes: startup, local storage, session recovery, native
observations, HTTPS requests (native resolution, each TCP and TLS attempt,
request, response, body and JSON decoding, with correlated identifiers and
durations) and network extension operations. It never records tokens, keys,
tunnel configurations, raw API bodies or addresses.

| Trace | Location |
| --- | --- |
| Application trace | `~/Library/Containers/com.fuzevpn.mac/Data/Library/Logs/FuzeVPN/diagnostic.log` (the application is sandboxed; `~/Library/Logs/FuzeVPN/` inside its container), private to the account, rotated at a bounded size |
| Native trace mirror | `~/Library/Containers/com.fuzevpn.mac/Data/Library/Application Support/FuzeVPN/native_diagnostic.log` (0600) |
| Network extension trace | inside the extension's root-only container; the application reads its tail through the `session.trace` request and keeps the mirror above, so a diagnostic still works when the extension is down |
| Pending diagnostics store | `~/Library/Containers/com.fuzevpn.mac/Data/Library/Application Support/FuzeVPN/DiagnosticsPending/`, AES-GCM encrypted with a key kept in the Keychain |

The native trace uses the closed vocabulary of the Windows native trace (at
most 64 KiB and 128 events): free text, paths and addresses cannot enter it.
Domain names and addresses of split tunnelling are never logged, only counts.

## Complete diagnostic

**Diagnostics → Diagnostic** runs the available checks, reads the current and
rotated application trace, collects the sanitized native trace and asks the
running network extension for a session snapshot (phase, owner, kill switch,
engine state). It prepares one complete document with the checks, the state
of the network extension, traffic counters and technical logs. The document is
tagged `os_family: macos`.

The complete document appears inline; **Copy** places it on the clipboard, so
that it can be attached to a support request. The **Send** action of the
Windows client is not offered: the application says that reports cannot be
sent from macOS yet. Collection works with or without an account. During a VPN
operation, checks that cannot run safely are marked as unavailable while the
passive evidence is still collected. A missing, unreadable or timed-out source
is identified in the document and does not erase the other sources.

Collecting never starts, stops or repairs the VPN, and never activates the
network extension.

### Report vocabulary

The document uses the version-1 support vocabulary of the Windows client, so
that support reads both the same way; the local trace keeps more detail:

- AmneziaWG shares the WireGuard channel and is reported with the protocol
  `unknown`; its `amneziawg` trace entries stay local.
- Stealth uses the `wireguard` area and protocol. Entry credentials, REALITY
  keys and XHTTP paths are never included.
- WireGuard candidate counts, handshake details, per-attempt counters and
  timings stay local; a failed final candidate gives a `connect_failed` event
  with the stage and overall timing.
- Uncaught Dart errors are recorded by category only (area `app`, event
  `uncaught_error`), without message or stack.
- The native event `config_removal_failed` (area `wireguard`) stays in the
  local native trace; reports do not carry it until the backend's closed
  vocabulary accepts it.
- The macOS-only codes (`extension_approval_required`,
  `extension_install_failed`, `application_location_required`,
  `vpn_permission_denied`) and the `os_error` detail, which replaces the
  Windows `win32_error`, appear in the local document only.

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
