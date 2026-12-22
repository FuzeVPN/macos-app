# Network protection, split tunnelling and recovery

On macOS every tunnel and every network rule belongs to the FuzeVPN packet
tunnel network extension and to the single **FuzeVPN** VPN configuration that
the application installs. The application never changes routes, DNS or
firewall rules itself. This page describes what the kill switch and split
tunnelling cover on macOS, where they differ from Windows, and how to recover
the network without the application.

## Kill switch on

With **Kill switch** enabled, the VPN configuration gets an on-demand
**Connect** rule and one of two macOS routing modes:

- **without split tunnelling**, `includeAllNetworks`: macOS sends all traffic
  into the tunnel and drops it itself whenever the session is not connected;
- **with split tunnelling** (include or exclude mode), `enforceRoutes`: under
  `includeAllNetworks` macOS ignores the routes that keep traffic out of the
  tunnel, so the session enforces its own routes instead, over the routing
  table and over applications that choose an interface. Blocking then comes
  from the extension's standby: if the extension itself stops, traffic uses
  the normal network until macOS restarts it (see
  [known limitations](#known-limitations)).

In both routing modes:

- before and between tunnels the session runs in **standby**, with blocking
  network settings and no engine: traffic is dropped, not sent in the clear,
  except the excluded address ranges and **Local network access** of exclude
  mode, which stay reachable, as on Windows;
- quitting the application does not lift the block: the extension runs
  independently of the interface;
- if the extension stops unexpectedly, macOS restarts it on demand and it
  restores the block, then reconnects by itself, trying again until it
  succeeds (see [on-demand restore](#on-demand-restore));
- a restart or a shutdown of the Mac, a logout and a user switch keep the
  protection: the on-demand rule starts the extension when traffic first
  needs the network, possibly only after a user logs in (see
  [known limitations](#known-limitations)), and it reconnects by itself.

Every explicit **Disconnect** first turns the on-demand rule off and saves the
configuration with a release mark (also when the rule was already off or no
session runs), then stops the session: an explicit disconnection always
restores normal access, and the extension refuses to start without the
application until the next connection. `includeAllNetworks` stays saved; with
on-demand off, it applies only while a session runs. Turning FuzeVPN off in
System Settings is a Disconnect too (see
[turning FuzeVPN off outside the application](#turning-fuzevpn-off-outside-the-application)).

A change of the kill switch setting applies to the next session start; while
connected, it takes effect at the next connection.

## Kill switch off

Without the kill switch, the tunnel claims every route and asks macOS to
enforce them (`enforceRoutes`), and on-demand is off. Nothing is blocked
before the tunnel exists, and a failed connection ends the session instead of
keeping a blocking standby, as the Windows client does without the kill
switch.

## On-demand restore

A session can start without the application: on demand, or from System
Settings, the VPN menu or `scutil`. The extension decides before it applies
any network setting, from the protection settings saved in the VPN
configuration and from how the previous session ended, which it records in
`session-end.json` beside the restore record (its state, the kind of stop and
the boot session; no secret):

| Previous session | Kill switch on | Kill switch off |
| --- | --- | --- |
| Ended without a stop (crash of the extension, power loss) | Restore | Refused |
| Stopped by a restart, a shutdown, a logout, a user switch or any other stop reason of macOS (for example a provider failure) | Restore | Refused |
| Turned off by the user in the same boot session (System Settings, the VPN menu, `scutil`) | Refused, record deleted | Refused |
| Disconnected in the application, configuration disabled or removed | Refused, record deleted | Refused |
| Unknown (no `session-end.json`, boot session unreadable) | Restore | Refused |

macOS reports a restart and a stop from System Settings with the same reason,
so a user stop is a Disconnect only when the next start comes in the same boot
session (`kern.bootsessionuuid`, else the boot time); a release outlives
restarts until the application connects again.

**Restore**: the extension enters standby with the fail-closed settings, then
replays its **restore record**, the last successful connection request. A
failed replay (no network yet, server unreachable) is tried again after 5 s,
15 s, 30 s, 1 min and 2 min, then every 5 minutes, and at once (at most every
5 seconds) when a network appears, the interface changes or the Mac wakes,
until it succeeds, the application takes over or the session stops. Without a
record the standby waits for the application. A WireGuard or OpenVPN
reconnection that the application asks for in such a session resumes from the
record of the same identity when the extension has nothing cached (Stealth
runs a full connection, AmneziaWG uses its saved profile); if that fails, the
application runs a full connection, while a cancellation or a stop of the
session ends the reconnection as cancelled.

**Refused**: the start fails, no network setting is applied and nothing is
blocked. Without the kill switch, only the application starts a session.

The restore record contains the private key of that connection. It is a file
readable only by root (0600, directory 0700) inside the extension's own
container, excluded from backups like `session-end.json`, and exists only
while the kill switch is on. It is kept across a restart, a shutdown, a logout
and a user switch. It is deleted on an explicit disconnection, a stop outside
the application (at the next start, or at once when the configuration is
disabled or removed), an identity reset (WireGuard or AmneziaWG), the deletion
of a profile and a change of owner. Once a stop begins, a connection that
completes afterwards neither saves the record nor marks the session running.

## Turning FuzeVPN off outside the application

Turning **FuzeVPN** off in System Settings → VPN, in the VPN menu or with
`scutil --nc stop`, and removing the configuration, are explicit Disconnects:

- with the kill switch, after a stop in System Settings, the VPN menu or
  `scutil`, the on-demand rule starts the session again at once; the
  extension sees a user stop in the same boot session, refuses to start,
  deletes its restore record and records the release. A removed
  configuration starts nothing again, and its record is deleted at the stop;
- the application, when it runs, turns the on-demand rule off and reports the
  stop to its interface, which then does not reconnect by itself after a
  drop, a wake or a network change. Connecting in the application, or a
  session that comes up, ends this state;
- without the kill switch, the session ends and the application treats a
  clean stop of a running session it did not ask for the same way, also
  when it comes during one of its own operations other than a connection
  the user asked for.

Enabling another VPN configuration disables FuzeVPN's, which the
application treats as a stop outside the application. Only a connection that
the user asks for enables FuzeVPN's configuration again, which disables the
other one.

A restart, a shutdown, a logout and a user switch are not Disconnects: the
protection and its record are kept. The application ignores the stops of a
logout, a restart or a shutdown it is part of (for two minutes after macOS
announces it, since nothing reports a cancelled logout), of a user switch
(while its account is switched out, and for ten seconds after it comes
back), and of an update of the extension. If the Mac restarts or shuts down
before on-demand tries again after a stop in System Settings, the next start
restores the session once.

In the window, such a stop settles like a **Disconnect** made there: the
state shows **Disconnected** with no error and no "disconnected
unexpectedly" notification, and nothing reconnects automatically (no
automatic reconnection, launch connection or reconnection after a location
change) until the user connects again. Every prepare (with the kill switch
or IPv4 only) and every connection that the window makes by itself
(automatic reconnection, launch connection, server-side location change) is
marked as automatic, and the application, not the extension, refuses it
while the stop holds, also when the stop comes between the prepare and the
connection, and when, while it waited, the extension refused a start made
without the application. The window settles the stop then. It also checks
the reported stop before it reconnects or connects at launch. A Connect that
only starts or waits for a server-side location change sends nothing to the
application's native side: when the stop it ended is still reported once the
change is ready, the reconnection counts as the user's own connection and
ends that stop.

The window also follows what macOS does without it. While it shows no
session, it reads the extension's state at each tunnel check (every 4
seconds): a session started from System Settings or restored on demand is
shown connected, with no notice left over, a blocking standby is shown
blocked and resumed by the automatic reconnection, and a block that ends is
shown as an interruption. An unanswered read changes nothing.

When a kill-switch session ends with no stop reported, the window waits
three tunnel checks (about 12 seconds) for on-demand to restore it, or for
the application to report a stop outside it, before its own automatic
reconnection starts a session. An on-demand start that ends at once does not
shorten or cancel that wait.

## Reaching the FuzeVPN service while traffic is blocked

While the kill switch blocks traffic in standby, the application still needs
the FuzeVPN API to prepare profiles. The extension then runs a loopback relay
on `127.0.0.1:<port>`. Each connection accepted there is joined, byte for
byte, to one of the addresses that the extension resolved itself for the API
host, on port 443, through the physical network; no other destination can be
requested. TLS stays end to end: the application verifies the API host name
and certificate, and the relay sees only ciphertext. At most 16 connections
run at once, with a 60-second idle timeout. The relay stops when the tunnel
is up.

Through this relay a window opened under a blocking kill switch loads the
account, the locations and the devices, and can retry the connection. When
the extension has no cached configuration to resume from, the automatic
reconnection loads the account and runs a full connection instead: the block
stays in place until the new tunnel is up. Only when the account cannot be
loaded does the window ask to disconnect before trying again. Windows has no
such relay and keeps these requests until the protection is released.

macOS cannot scope an exception to one process: any local process could use
this relay, but only to reach the FuzeVPN API addresses on port 443.

## IPv4 only

With **IPv4 only**, the tunnel claims all IPv6 traffic (`::/0`) and the
extension drops it, including split-tunnel exclusions and the local network.
Link-local IPv6 (`fe80::/10`) and on-link IPv6 neighbours may stay reachable,
because macOS scopes those routes to the interface. IPv6 VPN DNS servers are
removed from the profile; if none remains, the connection fails with
`wireguard_ipv4_unavailable`. An IPv6 Stealth transport address fails with
`stealth_transport_failed`, and server names are resolved to IPv4 addresses
only.

## Local network

While connected, the local network is unreachable, unless split tunnelling is
in exclude mode with **Local network access**. That option excludes the same
fixed list of local prefixes as Windows, with or without the kill switch, in
standby as in the tunnel:

```
10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16,
224.0.0.0/24, 239.0.0.0/8, 255.255.255.255/32,
fe80::/10, fc00::/7, ff01::/16, ff02::/16, ff03::/16, ff04::/16, ff05::/16
```

FuzeVPN does not use the macOS `excludeLocalNetworks` option, which exempts
whatever subnets the current network announces: a hostile network could
announce a subnet that covers Internet addresses and take that traffic out of
the tunnel.

Bonjour and mDNS are covered by `224.0.0.0/24` and `ff02::/16`. DHCP and
neighbour discovery never go through the tunnel interface.

## Split tunnelling

**Split tunneling** has the same settings and validation as on Windows: include
or exclude mode, at most 16 address ranges and 16 domains per list, the same
forbidden and reserved prefixes and names. AmneziaWG with split tunnelling is
refused, as on Windows.

- **Address ranges** become the included or excluded routes of the tunnel
  settings, computed by the same subtraction and normalisation rules as the
  Windows service.
- **Domains** cover their subdomains, as on Windows: the extension follows the
  answers of the VPN DNS servers, which cross the tunnel, and steers the
  addresses before the application gets them. Each mode does it its own way,
  because macOS can reset connections in progress whenever the routes of a
  tunnel change:
  - in **include** mode, the answers give the application substitute addresses
    in `240.96.0.0/17`, a range that no network uses and that the first tunnel
    settings route into the tunnel. The extension translates the packets
    between the two. The routes never change, and a substitute leads nowhere
    outside the tunnel, so a late extension does not send an included name to
    the physical network. The answers hide the aliases (CNAME) of included
    names, whose targets the system could ask to another resolver. Included
    names have no IPv6 address and no HTTPS record; names whose address is in a
    local network range keep it, and it is not tunnelled. Another site on an
    IP address of a listed name itself uses the VPN too, because that address
    is also routed (see below); a site that shares an address only with a
    subdomain does not;
  - in **exclude** mode, the extension keeps the answer, for one second at
    most, while it adds its addresses to the excluded routes. These changes are
    grouped and spaced (four in a row, then one per minute); a name whose
    addresses get no route in time stays in the VPN and is excluded at one of
    its next lookups. An address shared with other names (CDNs) is excluded
    for them too.
- The listed names themselves are also resolved once, before the connection
  request completes (A and AAAA records asked to the VPN DNS servers through
  the tunnel, at most 32 addresses per domain and 1024 in total), and their
  addresses are routed for the applications that do not use the system
  resolver.
- DNS stays in the VPN in exclude mode. In include mode the tunnel is not the
  primary network service: the listed domains and their subdomains are asked
  to the VPN DNS servers only; the other names are asked to them too, but macOS
  may turn to the resolvers of the physical network when they do not answer or
  answer with an error, also with the kill switch. With OpenVPN in include mode
  without listed domains, when neither the DNS protection nor the server's
  `block-outside-dns` is on, the resolvers of the physical network answer.
- Browsers with their own encrypted DNS, applications with their own resolver
  and encrypted-DNS configuration profiles do not use the VPN resolver: they
  bypass the ad blocker, and domain split tunnelling covers them only for the
  listed names, not their subdomains, at the addresses these names had when the
  tunnel started. The extension answers that the VPN resolver offers no
  encrypted endpoint and that the canary domain of Firefox does not exist, so
  the browsers that decide by themselves keep the system resolver.
- Connections opened before the VPN started, addresses an application still
  remembers from before, and addresses a protocol hands over in its own data
  (SIP, or passive FTP without `EPSV`) are not steered by a domain.
- With the kill switch, split tunnelling uses route enforcement instead of
  `includeAllNetworks` (see [kill switch on](#kill-switch-on)). While the
  tunnel is down, the standby blocks everything except the excluded address
  ranges and the local network of exclude mode; domain exclusions apply once
  connected. If the extension itself stops, the traffic it would tunnel is
  reachable until macOS restarts it: the listed ranges and domains in include
  mode, everything but the exclusions in exclude mode.
- There is no per-application split tunnelling, as on Windows.

## DNS and WebRTC protections

On Windows these protections are firewall rules. On macOS they are route-based
(`PlatformFeatures.routeBasedLeakProtection`): while connected, DNS and all
traffic go through the tunnel, and they are **guaranteed only together with
the kill switch**; with split tunnelling, only while the extension runs (see
**Kill switch with split tunnelling** in
[known limitations](#known-limitations)). macOS cannot block DNS ports (53
and 853) to excluded ranges without a content filter, which FuzeVPN does not
install.

## Known limitations

| Limitation | Details |
| --- | --- |
| Restart of the Mac | Traffic sent before the extension starts at boot is not guaranteed to be blocked; macOS has no boot-time filter for VPN applications. |
| Kill switch with split tunnelling | Blocking relies on the extension's network settings: while the extension is not running (a crash, its replacement by an update), traffic follows the normal routes until macOS restarts it on demand. Without split tunnelling, macOS drops that traffic itself. |
| Forwarded traffic | Virtual machines in bridged mode reach the network directly and bypass the VPN. NAT-mode virtual machines follow the host's routes, but those that use the DNS of the Mac, like the clients of Internet Sharing, probably cannot reach included domains: macOS is not expected to forward packets to their substitute addresses. Internet Sharing may not work while the kill switch is on. |
| Apple device services | AirDrop, Continuity, Sidecar and Internet Sharing may not work while the kill switch is on. |
| Traffic macOS always exempts | With the kill switch and no split tunnelling (`includeAllNetworks`), macOS still keeps out of the tunnel network control traffic such as DHCP, captive portal negotiation, cellular-only services, companion devices such as an Apple Watch and, from macOS 14.4, communication with devices connected over USB or Wi-Fi, for example Xcode with an iPhone. Under `enforceRoutes` (with split tunnelling, or without the kill switch), the device-communication exemption does not apply: that traffic follows the tunnel's routes. |
| System Settings | macOS always lets the user disconnect the VPN from System Settings, the VPN menu or `scutil`; FuzeVPN treats it as an explicit Disconnect (see [turning FuzeVPN off outside the application](#turning-fuzevpn-off-outside-the-application)). Connecting from there works only with the kill switch and when no Disconnect came first; otherwise connect in the application. macOS may show the refused start. |
| Multiple users | One FuzeVPN account per Mac: the VPN configuration, the extension and its restore record are shared by every account of the Mac. A logout or a user switch keeps the protection, so the next account's traffic goes through the previous account's connection until it connects or disconnects in FuzeVPN. |
| Stop outside the application while it is closed | The application does not look up an earlier refusal by itself at launch, so that an old error does not turn protection off: it reads the last error only after a status notification (whether macOS sends one at launch remains to be checked, see the [port status](porting-status.md)). Without the kill switch, a stop made while the application is not running is not seen by it. With the kill switch, the extension keeps refusing on-demand's attempts, and the application sees the stop at the first one made while it runs. In both cases a connection that the interface starts by itself before then (at launch, or after a drop) is not refused, unless another VPN configuration was enabled meanwhile. |
| Stages | The Windows connection stages `adapter_pending`, `adapter_create` and `routes_apply` are never reported on macOS. |
| Keychain | Identities and secure-store items survive the removal of the application; sign out (and reset identities) in the application first to delete them. |

## Recovering the network without the application

Any of these restores normal access:

1. **System Settings → VPN**: turn **FuzeVPN** off. This is an explicit
   disconnection. To remove the configuration completely, click the info
   button next to FuzeVPN and choose **Remove Configuration…**.
2. Terminal:

   ```sh
   scutil --nc list                 # shows the FuzeVPN configuration and its state
   scutil --nc status "FuzeVPN"
   scutil --nc stop "FuzeVPN"
   ```

   With the kill switch on, the on-demand rule starts the session again at
   once, but the extension refuses that start and blocks nothing (see
   [turning FuzeVPN off outside the application](#turning-fuzevpn-off-outside-the-application));
   until the application turns the rule off, `scutil --nc status` may show
   the attempts. Removing the configuration (step 1) ends them.
3. Check the network extension:

   ```sh
   systemextensionsctl list
   ```

   The FuzeVPN extension is listed as `com.fuzevpn.mac.tunnel` with its state
   (for example `[activated enabled]` or `[activated waiting for user]`).

## Removing FuzeVPN

1. Disconnect.
2. In the **macOS** section of the settings, choose **Uninstall network
   extension**. The application turns on-demand off, stops the session,
   removes the VPN configuration and asks macOS to deactivate the extension;
   macOS may ask for confirmation.
3. Quit FuzeVPN and move it from Applications to the Trash.

If the application is deleted first, macOS asks to remove its system extension
when the application is moved to the Trash; remove the leftover VPN
configuration in **System Settings → VPN** as described above. Without split
tunnelling, a configuration left with the kill switch on and no extension can
keep traffic blocked until it is removed.

Developers with system extension developer mode can also run
`systemextensionsctl uninstall <Team ID> com.fuzevpn.mac.tunnel`; on a normal
Mac this command requires System Integrity Protection to be disabled, so use
the steps above instead.
