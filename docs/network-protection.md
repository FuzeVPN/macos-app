# Network protection, split tunnelling and recovery

On macOS every tunnel and every network rule belongs to the FuzeVPN packet
tunnel network extension and to the single **FuzeVPN** VPN configuration that
the application installs. The application never changes routes, DNS or
firewall rules itself. This page describes what the kill switch and split
tunnelling cover on macOS, where they differ from Windows, and how to recover
the network without the application.

## Kill switch on

With **Kill switch** enabled, the VPN configuration uses the system option
that sends all traffic into the tunnel (`includeAllNetworks`, except in split
tunnelling include mode, see below) and an on-demand **Connect** rule:

- before and between tunnels the session runs in **standby**, with blocking
  network settings and no engine: traffic is dropped, not sent in the clear;
- quitting the application does not lift the block: the extension runs
  independently of the interface;
- if the extension stops unexpectedly, macOS restarts it on demand and it
  restores the block, then reconnects by itself (see
  [on-demand restore](#on-demand-restore));
- after a restart of the Mac, the on-demand rule starts the extension when
  traffic first needs the network, possibly only after a user logs in (see
  [known limitations](#known-limitations)).

Every explicit **Disconnect** first turns the on-demand rule and
`includeAllNetworks` off and saves the configuration, then stops the session:
an explicit disconnection always restores normal access.

A change of the kill switch setting applies to the next session start; while
connected, it takes effect at the next connection.

## Kill switch off

Without the kill switch, the tunnel claims every route and asks macOS to
enforce them (`enforceRoutes`), and on-demand is off. Nothing is blocked
before the tunnel exists, and a failed connection ends the session instead of
keeping a blocking standby, as the Windows client does without the kill
switch.

## On-demand restore

When macOS restarts the session on demand (after a crash of the extension or a
restart of the Mac), the provider reads the protection settings saved in the
VPN configuration and enters standby with the fail-closed settings. If the kill
switch is on, it also reads its **restore record**, the last successful
connection request, and reconnects by itself. Without the kill switch it
stays in standby and the next connection comes from the application.

The restore record contains the private key of that connection. It is a file
readable only by root (0600, directory 0700) inside the extension's own
container and exists only while the kill switch is on. It is deleted on an
explicit disconnection, an identity reset (WireGuard or AmneziaWG), the
deletion of a profile and a change of owner.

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
in exclude mode with **Local network access**. That option excludes the
same fixed list of local prefixes as Windows (not the macOS
`excludeLocalNetworks` option):

```
10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16,
224.0.0.0/24, 239.0.0.0/8, 255.255.255.255/32,
fe80::/10, fc00::/7, ff01::/16, ff02::/16, ff03::/16, ff04::/16, ff05::/16
```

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
- **Domains** are resolved by the extension when the connection starts (A and
  AAAA records through the physical network, at most 32 addresses per domain
  and 1024 in total), and resolved again every 300 seconds, when the tunnel
  settings are applied again. Windows instead follows each DNS answer:
  on macOS, an address that a listed domain starts using between two
  refreshes is routed like any other address until the next refresh.
- DNS stays in the VPN in both modes (the VPN DNS servers answer every name).
  Browsers with their own encrypted DNS, applications with their own resolver
  and encrypted-DNS configuration profiles do not use the VPN resolver: they
  bypass domain split tunnelling and the ad blocker.
- In include mode with the kill switch, the listed ranges stay blocked when
  the tunnel is down. `includeAllNetworks` cannot be used in include mode, so
  if the extension itself stops, those ranges are reachable until macOS
  restarts it.
- There is no per-application split tunnelling, as on Windows.

## DNS and WebRTC protections

On Windows these protections are firewall rules. On macOS they are route-based
(`PlatformFeatures.routeBasedLeakProtection`): while connected, DNS and all
traffic go through the tunnel, and they are **guaranteed only together with
the kill switch**. macOS cannot block DNS ports (53 and 853) to excluded
ranges without a content filter, which FuzeVPN does not install.

## Known limitations

| Limitation | Details |
| --- | --- |
| Restart of the Mac | Traffic sent before the extension starts at boot is not guaranteed to be blocked; macOS has no boot-time filter for VPN applications. |
| Forwarded traffic | Virtual machines in bridged mode reach the network directly and bypass the VPN. NAT-mode virtual machines follow the host's routes. Internet Sharing may not work while the kill switch is on. |
| Apple device services | AirDrop, Continuity, Sidecar and Internet Sharing may not work while the kill switch is on. |
| System Settings | macOS always lets the user disconnect the VPN from System Settings; FuzeVPN treats it as an explicit Disconnect. |
| Multiple users | The VPN configuration is shared by every account of the Mac. Another account's FuzeVPN sees the same configuration; there is no automatic release when a user logs out. |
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

   With the kill switch on, the on-demand rule may start the session again;
   remove the configuration (step 1) if the application cannot be opened.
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
configuration in **System Settings → VPN** as described above. A
configuration left with the kill switch on and no extension can keep traffic
blocked until it is removed.

Developers with system extension developer mode can also run
`systemextensionsctl uninstall <Team ID> com.fuzevpn.mac.tunnel`; on a normal
Mac this command requires System Integrity Protection to be disabled, so use
the steps above instead.
