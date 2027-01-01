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
  into the tunnel, whatever its routes, and is expected to drop it while a
  session exists without a working tunnel (it connects, waits in standby or
  stops). Whether macOS also drops it between the end of a session, after a
  crash of the extension for example, and the next one that the on-demand
  rule starts is not measured yet (see the
  [port status](porting-status.md#interval-without-an-extension));
- **with split tunnelling** (include or exclude mode), `enforceRoutes`: under
  `includeAllNetworks` macOS ignores the routes that keep traffic out of the
  tunnel, so the session enforces its own routes instead, over the routing
  table and over applications that choose an interface. Apple's documents
  disagree on whether this covers the default route, which a hostile network
  could then override with more specific ones: the session therefore claims
  both halves of the address space as well (`0.0.0.0/1` and `128.0.0.0/1`,
  `::/1` and `8000::/1`). Not yet measured on a Mac, see the
  [port status](porting-status.md#routes-of-the-standby-and-of-the-tunnel). Blocking then comes
  from the extension's standby: while the extension itself is not running,
  traffic uses the normal network (see
  [known limitations](#known-limitations)).

In both routing modes:

- before and between tunnels the session runs in **standby**, with blocking
  network settings and no engine: traffic is dropped, not sent in the clear,
  except the excluded address ranges and **Local network access** of exclude
  mode, which stay reachable, as on Windows;
- quitting the application does not lift the block: the extension runs
  independently of the interface. It resumes by itself only a connection that
  succeeded since the last **Disconnect**. Without one, the block stays until
  FuzeVPN is opened again, even after a restart of the Mac. The Quit dialog
  warns of a block that can remain, during a connection and after its failure;
- if the extension stops unexpectedly, macOS normally starts it again on
  demand, which Apple does not guarantee. It then restores the block and
  reconnects by itself, trying again until it succeeds (see
  [on-demand restore](#on-demand-restore)). It does the same when only the
  tunnel engine stops, without the application (see
  [recovery of a running session](#recovery-of-a-running-session));
- while the application is open with automatic reconnection on, it does not
  depend on macOS: when no session comes back within about 20 seconds, it
  starts one itself;
- a restart or a shutdown of the Mac, a logout and a user switch keep the
  on-demand rule. macOS can start the extension when traffic first needs
  the network, possibly only after a user logs in. Traffic may leave before
  the extension starts (see [known limitations](#known-limitations)).

The on-demand rule goes on when the first session runs, so a first connection
that cannot start a session leaves no block behind. macOS may still make that
start again by itself once a network is back (not yet checked on a Mac): when
the application reports the failure, it saves a release, as after a
Disconnect, and the extension refuses that start. Once on, the rule stays on
through every later connection, resumption and restart of the session:

- a failed or interrupted connection leaves the rule in place. The window
  and Quit dialog report blocking only when the extension confirms a
  blocking plan with no route exceptions. They can still offer **Disconnect**
  when the protection is partial or cannot be verified.
- when the session restarts for other protection settings, macOS starts it
  again on demand if the application ends in between. The application
  announces that stop to the extension, which does not take it for the
  user's;
- a session that lost its rule (the application ended before it was saved)
  gets it back at the next launch of the application, or when a session comes
  up while it runs. Quit waits for a rule that is being saved.

**Disconnect** first asks macOS to turn off the on-demand rule and
`includeAllNetworks` and save a release marker, even if the rule was already
off or no session runs. It then asks the extension to release the connection
and macOS to stop the session. The extension of a session that is still
starting or ending may not answer: the application does not ask it, and stops
that session if nothing else has changed the saved configuration. A saved
marker prevents the extension from starting without the application until the
next connection saves the protection settings again.

If macOS refuses the save, the application still attempts the stop and retries
the save while it can verify the same target. A failed check interrupts that
attempt. The extension can refuse on-demand starts once it receives the
release request. If no session was running, the rule may start one before
the release is saved: the same **Disconnect** stops it. The application checks
the pending release again when the session changes state and leaves a detected
replacement alone.

Once the session is shown as disconnected, the window points to System
Settings → VPN if a refused save may have left the rule on. A failed
configuration read that prevented the retry keeps that warning in place.
Removing the configuration there can restore access (see
[recovering the network](#recovering-the-network-without-the-application)).
The same notice can appear after signing out or removing this Mac from the
account, including in the sign-in window.
Turning FuzeVPN off in System Settings is a Disconnect too (see
[turning FuzeVPN off outside the application](#turning-fuzevpn-off-outside-the-application)).

The kill switch, the other protections and split tunnelling can only be
changed after a **Disconnect**, and apply to the next connection.

The on-demand rule can be on while no session runs, for example after a
restart of the Mac without network: macOS then starts the VPN by itself, with
the settings of the last connection. The application reports that rule to its
window, unless it belongs to the connection of another account of the Mac.
The window says so, offers **Disconnect**, which turns the rule off, and keeps
the settings locked until then; **Connect** stays available. Without split
tunnelling, once no session has answered for about 15 seconds, the window says
instead that the state of the VPN cannot be confirmed, also for the rule of
another account, and the settings stay locked (see
[turning FuzeVPN off outside the application](#turning-fuzevpn-off-outside-the-application)).
Signing out of the account, forgetting this device or removing it from the
account turns the rule off as well.

## Kill switch off

Without the kill switch, the tunnel claims every route (in include mode, only
those of the list) and asks macOS to enforce them (`enforceRoutes`), and
on-demand is off. Outside a connection attempt nothing is blocked, except IPv6
before a connection with **IPv4 only**: a failure ends the session instead of
keeping a blocking standby. Windows keeps the IPv6 block of **IPv4 only** after
a failure; on macOS, the system would show a connected VPN while IPv4 traffic
leaves in clear.

An attempt with WireGuard, Stealth or AmneziaWG already holds the traffic that
the routes of its tunnel cover, until it succeeds or fails: up to 8 seconds
for each address of the server, plus up to 15 seconds when the server answers
but no traffic passes. On a network that blocks UDP, for example, the Internet
is out of reach for that time. In include mode only the listed ranges and the
VPN DNS servers are held, and in exclude mode the exclusions stay outside. An
OpenVPN attempt holds nothing: its routes are applied once its session with
the server is established.

An established tunnel whose server stops answering is not a failed
attempt: it keeps its routes, so traffic stays blocked, and it goes on
retrying until the server answers or the user disconnects. OpenVPN behaves as
WireGuard here: OpenVPN 3 Core has no time limit of its own once the session is
established. When an engine does end by itself (OpenVPN with refused
credentials, for example), the VPN session ends too and normal access returns,
also with **IPv4 only**.

Over such a silent session, the window says that the traffic of the VPN stays
blocked, and shows the tunnel again as soon as its server answers. With
**OpenVPN** as the chosen protocol, the automatic reconnection leaves the
session to these retries, however long the outage lasts: it connects again only
once the engine has ended, when another server was chosen meanwhile, or when
the certificate has expired or was refused. Its routes also hold the requests
to the FuzeVPN API: in the last two cases the session ends first, and an
account that could not be checked at launch loads once the server answers
again. With the other protocols, and with
OpenVPN when **Automatic** chose it, it does not wait for that server: it
connects again, also when FuzeVPN opens over a session that already went
silent, and if that attempt fails, the session ends and normal access returns
until a later attempt succeeds. An extension that does not say whether its
tunnel works is left alone.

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
| Turned off by the user in the same boot session (System Settings, the VPN menu, `scutil`) | Refused; record deleted 5 minutes after the stop | Refused |
| Disconnected in the application, configuration disabled or removed | Refused, record deleted | Refused |
| Unknown (no `session-end.json`, boot session unreadable) | Restore | Refused |

macOS reports a restart and a stop from System Settings with the same reason,
so a user stop is a Disconnect only when the next start comes in the same boot
session (`kern.bootsessionuuid`, else the boot time). macOS may also try to
start the session again while the Mac is still restarting: that start is
refused, but the stop becomes a release only once it is 5 minutes old, longer
than any restart takes, counted while the Mac is awake. A release outlives
restarts until the application connects again.

**Restore**: the extension enters standby with the fail-closed settings, then
replays its **restore record**, the last successful connection request. A
failed replay (no network yet, server unreachable) is tried again after 5 s,
15 s, 30 s, 1 min and 2 min, then every 5 minutes, and at once (at most every
5 seconds) when a network appears, its interface or address changes or the Mac
wakes, until it succeeds, the application takes over or the session stops.
Without a record the standby waits for the application. A WireGuard or OpenVPN
reconnection that the application asks for in such a session resumes from the
record of the same identity when the extension has nothing cached (Stealth
runs a full connection, AmneziaWG uses its saved profile), always with the
protection settings that the application prepared last; if that fails, the
application runs a full connection, while a cancellation or a stop of the
session ends that attempt as cancelled. With the kill switch on, another one
follows within 5 minutes unless FuzeVPN was turned off.

The access that a Stealth connection uses ends after some days. The
application renews it while it runs and gives the new one to the extension,
which puts it in the record of that connection. The extension cannot renew it
without the application (see [known limitations](#known-limitations)).

**Refused**: the start fails and the extension applies no network setting, so it
blocks nothing itself. With the kill switch and no split tunnelling, macOS may
still drop traffic for as long as the on-demand rule and `includeAllNetworks`
are saved (not yet checked on a Mac, see the
[port status](porting-status.md#to-validate-on-a-mac)). The application saves
both off as soon as it sees the refusal; without the application, remove the
configuration (see
[recovering the network](#recovering-the-network-without-the-application)).
Without the kill switch, only the application starts a session.

When the application resumes a session that ended without it (a drop, a wake,
a network change), its start says so. The extension refuses it, as in the
table, after a user stop of the same boot session or a release, with or
without the kill switch: macOS does not always tell the application of a stop.
A connection that the user asks for, or at launch, is never refused so.

The restore record is replayed with the protection settings of the session,
not with those saved with it. It contains the private key of that connection.
It is a file readable only by root (0600, directory 0700) inside the
extension's own container, excluded from backups like `session-end.json`, and
exists only while the kill switch is on. It is kept across a restart, a
shutdown, a logout and a user switch. A successful connection replaces it,
including an AmneziaWG reconnection from the application's saved profile.
When the application must save an AmneziaWG profile or promote a renewed
OpenVPN key, it first confirms the Keychain write to the extension. If this
confirmation never arrives or a connection attempt fails, the extension keeps
the previous eligible record. The record is deleted on an
explicit disconnection, a stop outside the application (5 minutes later, or
at once when the configuration is disabled or removed), the removal of the
identity it connects with (WireGuard or Stealth, AmneziaWG, OpenVPN; those of
the other protocols do not matter), a connection by another macOS user or
FuzeVPN account, and a preparation or a connection with the kill switch off.
Before a new connection the provider discards any record whose account
remains unreadable after a retry. During autonomous recovery it waits and
tries again. When no session
runs, or when it does not answer, the extension cannot be told of a
disconnection or of a removed identity. The application then marks the saved
VPN configuration, and the next start of the extension deletes the record, of
any protocol, before it uses anything. Until then the file stays, readable
only by root. If macOS refuses to save the invalidation after an identity
removal, the application reports incomplete cleanup. It retries every 15
seconds while open, on the next launch and before initiating another
connection. Until macOS accepts the change, an extension that starts by
itself can still try the previous identity.

Once a stop begins, a connection that completes afterwards neither saves the
record nor marks the session running.

## Recovery of a running session

With the kill switch on, a session can enter standby after an engine stop
or a failed connection. The extension requests blocking routes. The window
confirms coverage once macOS has accepted the current standby plan. Any
direct routes in that plan remain outside the block. The following rules
govern recovery.

- after an engine stop, the extension replays the restore record at once, then
  with the delays of the on-demand restore. An engine that stops again less
  than a minute after an attempt continues these delays;
- a request of the application that prepares, starts or ends a connection
  interrupts a replay in progress, and the application drives the recovery
  from then on. A **Disconnect** therefore never waits for a replay;
- when the application has asked nothing for 3 minutes (it was quit, or it
  ended, during its own attempts), the extension replays the record again.
  This includes a connection that the user cancelled before quitting: with the
  kill switch on, only **Disconnect** gives the session up;
- a tunnel whose server stopped answering keeps its engine, which goes on
  trying, and whose routes hold the requests to the FuzeVPN API. An attempt of
  the application that needs the API, for another server or with OpenVPN
  instead of the other protocols, or the reverse, stops that engine first, as
  does any attempt after a lost AmneziaWG tunnel. The application reaches the
  API through the relay, including when a confirmed standby has exclusions;
- blocking settings that macOS refuses are applied again with the same delays.
  Until then the session never claims a tunnel, and a new preparation applies
  them first.

While the application is open, its automatic reconnection drives this
recovery. It makes five attempts, 3, 6, 12, 24 then 48 seconds apart, then one
every 5 minutes, also without the kill switch (except over an OpenVPN session
that still retries, see [kill switch off](#kill-switch-off)): nothing tells the
application that an outage beyond the router has ended. It stops when a
connection succeeds, when the user disconnects, or on an answer of the server
that only the user can settle (an ended session or subscription, a device
limit, a revoked profile). A network change or a wake starts the five attempts again;
network changes do so at most five times in one interruption, so that those an
attempt causes do not repeat it without end. Each of the five attempts that
fails is notified, and its notification replaces the previous one; the later
attempts are not. The Windows client stops after the five attempts and waits
for such an event or the user.

Behind the kill switch, with or without exclusions, traffic does not stay
blocked without any attempt due either: after a connection that the user asked
for and that failed, an attempt that ended as cancelled, or this option turned
on meanwhile, one attempt follows every 5 minutes, without a notification. It
aims at the server selected in the window. After a server change that failed,
the first one may still ask the extension for its last tunnel: the next one then
goes to the server selected. A **Try again** that fails meanwhile and a wake
start the five attempts again. A network change does not, nor does a session
that macOS starts again between two attempts: an attempt that gives up each time
would start the next one itself. When the session ends with the attempt and
macOS then starts it again, the next attempt follows within seconds, each time.
When the answer to the first connection of this Mac was lost and the account
does not list it, each attempt only reads that list again: **Try again** adds
this Mac. The answers that only the user can settle end these attempts as well.
None starts once the server chosen has left the list, where the window asks for
another one, nor after a
**Disconnect**, a stop made outside the application or the removal of this Mac
from the account, while a server change is followed, over the session of
another macOS account, nor without an account, except for a tunnel that the
extension may resume without one. An attempt cancelled while it prepares the
protection counts as a stop made outside the application: macOS gives the same
answer to both.

Without the kill switch, nothing is blocked between two attempts and the main
button connects at once. The window then says that FuzeVPN will try again by
itself, and offers **Disconnect** beside it, as the menu bar does: it ends the
attempts until the user connects.

The attempts also run while the saved account cannot be checked yet, for
example when FuzeVPN opened without Internet access: the extension resumes its
tunnel without the account, and an attempt that needs a full connection loads
the account first. After each attempt, an account still unchecked is checked
again. An account that the service then refuses ends them, except for a tunnel
that the kill switch may resume without one.

Without the kill switch, they also follow a connection at launch that failed,
before the service answered or after: with a stored activation, it does not
wait for the Wi-Fi to be joined, and the VPN server may not answer yet. They do
not when only the user can settle the failure, such as a refused VPN
configuration, a saved server that must be replaced, AmneziaWG with the split
tunnel on or, when the service could be reached at that launch, an update that
Stealth needs. Behind the kill switch, with or without exclusions, loading the
account resumes that connection; when the account was loaded already, one attempt
follows every 5 minutes, as above.

Another server chosen while traffic is blocked is connected to at once, and
the attempts that follow go to it, not to the one that was lost. While an
attempt runs, no server can be chosen: the **Locations** page asks to wait. A
**Connect** or **Try again** that fails between two attempts starts them again,
with or without the kill switch. So does another protocol chosen in the place
of a blocked AmneziaWG, and the attempts then use it. None of these releases
the kill switch. When the tunnel comes back on the previous server first, the
window says that the change of server failed. A change that the user confirms
after the tunnel was lost is handled in the same way, with or without the kill
switch, once the attempt that may be running has ended. A **Disconnect** asked
for meanwhile wins: only the choice of the server is kept.

A stored activation connects without asking the FuzeVPN service. When no server
answers it, the subscription is read once: an ended one is named, and stops the
attempts, instead of leaving a silent server as the only explanation. When the
service cannot be reached either, nothing is concluded.

Before each attempt, and again once the extension has prepared it, the
application checks whether a tunnel runs: one that the extension resumed
meanwhile is shown as it is, not rebuilt. A wake or a network change never
rebuilds a tunnel that still runs either, since the extension moves its engine
to the new network by itself.

An OpenVPN certificate in its last 14 days is renewed before a reconnection.
When the FuzeVPN service cannot be reached, or cannot renew it for now, the
attempt goes on with the current certificate, which is still valid, and the
renewal stays due.

When no server answers an OpenVPN tunnel resumed from its saved profile, the
next attempt asks the FuzeVPN service for the profile again: the address or the
key of the server may have changed. The one after resumes the saved profile
again, and so on, since only that works while the service cannot be reached.

Without the kill switch, a standby only leads from a preparation (**IPv4
only**, or a change of server) to its connection. If the application has asked
nothing for 3 minutes (it was quit in between), the extension ends the session.

## A change of server that fails

Before a change of server stops the tunnel, the application asks the FuzeVPN
service for the list of devices through it. If the service answers with an
error, or if no account is left to ask it with, the tunnel stays up and the
window says that the change failed, and why when the account itself is refused
(subscription, e-mail address to confirm). When the account session has ended,
the window says so too and, instead of offering another change, asks for the
sign-in, which keeps the tunnel on macOS.

When there is no answer within 10 seconds, the tunnel itself may be what no
longer works. With WireGuard, AmneziaWG and Stealth the change then goes on,
because the connection to the previous server is kept on this Mac. An OpenVPN
tunnel is left alone instead (see [known limitations](#known-limitations)).

When the service fails, or refuses the new server, once the tunnel is stopped,
the application connects again by itself where the service has the device:

- with WireGuard, AmneziaWG and Stealth at once, normally to the previous
  server, which also works while the service cannot be reached;
- with OpenVPN, or when that connection fails too, by automatic reconnection
  if it is on.

When the VPN server chosen does not answer, the service already has the device
there. The automatic reconnection, if it is on, then goes on to that server at
its usual pace, with any protocol, until it answers.

The service often carries an OpenVPN change out in several steps, which the
application follows once the tunnel is stopped. The automatic reconnection then
starts when the change ends without a tunnel: the service gave it up, no longer
knows it, refused it after making it wait, or refused the connection that
followed. When an automatic reconnection asked for the change itself, its
attempts start again after any failure of that connection.

When an earlier change is still in progress on the service, the application
waits for it to end. Another server chosen meanwhile takes its place: the
automatic reconnection then connects to that one.

Traffic stays blocked in between with the kill switch on. A refusal of the
account (subscription, session) waits for the user. So does a failure of this
Mac without the kill switch; behind it, the slow attempts follow. A
**Disconnect** ends any of this at once. Without the kill switch, nothing is
blocked while the service carries the change out: the window and the menu bar
then offer that **Disconnect** beside the main button.

WireGuard and OpenVPN share the one session of the extension, which a
**Disconnect** releases with its kill switch. Connecting with the other
protocol, or renewing an OpenVPN profile, while a tunnel runs therefore only
stops its engine: traffic stays blocked until the new tunnel is up.

## A Disconnect that is interrupted

The application carries a **Disconnect** to its end, so Quit waits for it (see
[window and menu bar](architecture.md#window-and-menu-bar)). When the
application ends before that all the same (a crash, a forced quit, a logout):

- once the extension has received the disconnection, it ends the session by
  itself if the application has not stopped it within 5 seconds;
- once the release mark is saved, the next launch of the application finishes
  the Disconnect before anything else, instead of resuming the session, and
  the window shows **Disconnected**. No automatic reconnection or launch
  connection starts until the user connects;
- before that, nothing was saved: the session goes on, as if the user had not
  disconnected. This is only possible while the Disconnect waits for the
  connection it interrupts, or for the configuration to be saved (a save that
  macOS refuses does not hold up the first point).

A **Cancel** or a **Disconnect** made during a connection waits for the one
request to the FuzeVPN service that this connection has already sent (the
enrollment of the Mac or the preparation of another protocol, for example): the
service keeps what it answers, so the application reads the answer. This takes
at most about 20 seconds, during which the window shows that it disconnects and
the kill switch keeps blocking.

At the first connection, the save waits for the user to answer the request of
macOS to add the VPN configuration, for as long as it takes. **Cancel** and
**Disconnect** wait with it: nothing runs nor blocks meanwhile, and the window
says that macOS expects an answer.

## Turning FuzeVPN off outside the application

Turning **FuzeVPN** off in System Settings → VPN, in the VPN menu or with
`scutil --nc stop`, and removing the configuration, are explicit Disconnects:

- with the kill switch, after a stop in System Settings, the VPN menu or
  `scutil`, the on-demand rule starts the session again at once; the
  extension sees a user stop in the same boot session and refuses to start.
  5 minutes after the stop, it deletes its restore record and records the
  release. A removed configuration starts nothing again, and its record is
  deleted at the stop;
- the application, when it runs or as soon as it is opened and sees a refused
  start, saves the same release as its own **Disconnect** (on-demand rule and
  `includeAllNetworks` off, release mark) and reports the stop to its
  interface, which then does not reconnect by itself after a drop, a wake or
  a network change. Connecting in the application, or a session that comes
  up, ends this state. The release mark is saved even when on-demand was
  already off, so that a start from System Settings after a restart does not
  restore the connection;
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
less than 5 minutes after a stop in System Settings that the application did
not see, the next start restores the session once: the extension cannot tell
that stop from the restart's.

In the window, such a stop settles like a **Disconnect** made there: the state
shows **Disconnected** with no error and no "disconnected unexpectedly"
notification, and nothing reconnects automatically (no automatic reconnection,
launch connection or reconnection after a location change) until the user
connects again. Every prepare (with the kill switch or IPv4 only) and every
connection that the window makes by itself (automatic reconnection, launch
connection, server-side location change) is marked as automatic, and the
application refuses it while the stop holds, also when the stop comes between
the prepare and the connection, and when, while it waited, the extension refused
a start. The window settles the stop then. It also checks the reported stop
before it reconnects or connects at launch. A Connect that only starts or waits
for a server-side location change sends nothing to the application's native
side: when the stop it ended is still reported once the change is ready, the
reconnection counts as the user's own connection and ends that stop.

The window checks the extension every 4 seconds while idle. It compares
the current account, engine, generation and acknowledged routing scope
even when the session phase stays the same. A tunnel started from System
Settings or restored on demand appears as connected. Only a confirmed
standby without direct routes is shown as fully blocked. An incomplete
observation withdraws a previous confirmation and keeps **Disconnect**
available until a complete observation resolves the state. If a session ends
after a failed **Disconnect**, the window treats this as the requested stop.

When a kill-switch session ends with no stop reported, the window waits
three tunnel checks (about 12 seconds) for on-demand to restore it, or for
the application to report a stop outside it, before its own automatic
reconnection starts a session. An on-demand start that ends at once does not
shorten or cancel that wait. The window waits in the same way when a network
change or a wake comes just after the session ended, and when an attempt finds
that the blocked session it was to resume is gone. Without split tunnelling,
the application reports after 15 seconds that no session answers the rule, which
ends that wait. The window then says that the state of the VPN cannot be
confirmed, never that traffic is blocked. It tries again by itself when
automatic reconnection is on, and offers **Try again** and **Disconnect**. Its
attempts end when another account of the Mac turns that rule off. With neither
the account loaded nor automatic reconnection on, it asks for a **Disconnect**.

## Reaching the FuzeVPN service while traffic is blocked

While the kill switch blocks traffic in standby, the application still needs
the FuzeVPN API to prepare profiles. The extension then runs a loopback relay
on `127.0.0.1:<port>`. Each connection accepted there is joined, byte for
byte, to one of the addresses that the extension resolved itself for the API
host, on port 443, through the physical network. TLS stays end to end: the
application verifies the API host name and certificate, and the relay sees
only ciphertext. The relay stops when the tunnel is up.

These addresses belong to a CDN that serves many other sites, and macOS cannot
scope a loopback port to one process. The relay therefore opens nothing before
it has checked the first bytes of a connection, within 5 seconds:

- a random token of 32 bytes, created with the session. Only the application
  receives it, with the port, through the provider messages of its own VPN
  configuration;
- then a TLS ClientHello that names the API host exactly. Another name, no
  name or an encrypted one (ECH) closes the connection.

At most 16 connections of the application run at once. Every 15 seconds the
relay closes connections idle for at least 60 seconds. Changing the system
clock does not affect this interval. Connections without the token never take
their place. At most 16 of them wait, and the oldest one makes room for a new
one. If TCP cannot connect within 3 seconds, the relay tries the next address.
Once TCP connects, the relay never replays the stream. It prefers the last
address that returned data. If the server closes before replying or sends
nothing for 3 seconds, the next connection tries other addresses first. A late
reply restores the preference.

The extension asks the resolvers again each time the application asks for the
relay: at most every 30 seconds, and after each connection that failed. The
names it resolves outside the tunnel (the API host and VPN servers given by
name) are asked in clear, so the resolvers see them: those typed in System
Settings first, then those the network announced when the first ones give no
usable answer. On a network without IPv4 the extension prioritises IPv6
resolvers, keeping that order within each family. The physical interface
cannot reach a resolver on the Mac itself (`127.0.0.1`), so the extension
skips it. With **IPv4 only** it also skips IPv6 resolvers. When the network
service has no other resolver, `1.1.1.1`, `9.9.9.9` and `8.8.8.8` are asked.
If the physical interface or its network service is unknown, or the DNS
settings cannot be read, the lookup fails without using those public
resolvers. The extension keeps up to eight candidate addresses,
alternating IPv4 and IPv6 when both are available. On a network without IPv4
it uses the first resolver that provides a usable IPv6 address. If none does,
it tries IPv4 answers within the remaining lookup time. The relay tries IPv6
before IPv4 on that network even if IPv4 worked on the previous network.

Through this relay a window opened under a blocking kill switch loads the
account, the locations and the devices, and can retry the connection. When
the extension has no cached configuration to resume from, the automatic
reconnection loads the account and runs a full connection instead: the block
stays in place until the new tunnel is up. When the account cannot be loaded,
the window says that the reconnection failed and goes on verifying the saved
session, with delays that grow to 5 minutes. Once the account is loaded it
reconnects, or offers **Try again** when automatic reconnection is off.
**Disconnect** is offered from the first moment the block is known, before the
account has answered. Windows has no such relay and keeps these requests until
the protection is released.

When the service ends the account session while a tunnel or the kill switch
is in place, the window and a notification say so. The runtime still resumes
its last WireGuard, AmneziaWG or OpenVPN connection by itself, which needs no
account, also when a **Try again** was the request that the service refused.
Stealth waits for the account with the traffic blocked, and so does Windows
once its service has nothing to resume from. On macOS the attempts go on until
one succeeds: the extension answers the same when it has nothing and when its
restore record failed, after a restart of the Mac without network for example.
A window opened again under the block learns the protocol tried last, not the
one that the extension resumes. After Stealth, the last step of **Automatic**,
it asks for a WireGuard connection: if the last one used AmneziaWG or OpenVPN,
the traffic stays blocked until the sign-in.

On macOS the account that enrolled this Mac can sign in again over a running
tunnel with a known scope. Under a confirmed full block, only e-mail and
password sign-in is available through the extension's relay. The browser
cannot use the relay. With a partial standby or unknown protection, choose
**Disconnect** before signing in. The prompt checks these conditions again
if the applied routes change while credentials are being entered.

After sign-in under a full block, the connection starts and the block stays
until the tunnel is up. It starts later when the service is still carrying out a
change of server: once that change ends, and to the server chosen since, if
another one was. If the connection fails, the automatic reconnection goes on,
now with the account and to that same server. Another account, and Windows,
must disconnect first.

A sign-in after a **Disconnect** connects nothing on macOS, even when the
service had refused a connection for want of a valid session: the user presses
**Connect** again. A **Disconnect** that failed counts too: the window keeps
offering it after the sign-in. On Windows, where that Disconnect is a step of
the sign-in, the refused connection follows.

The browser has no access to this relay. While traffic is blocked, the window
says to disconnect first beside the actions that open the FuzeVPN website, the
Web support included. The text leaves during an attempt to reconnect, and the
window that opens the releases page does not show it.

## IPv4 only

With **IPv4 only**, the tunnel claims all IPv6 traffic (`::/0`) and the
extension drops it, including split-tunnel exclusions and the local network.
Link-local IPv6 (`fe80::/10`) and on-link IPv6 neighbours may stay reachable,
because macOS scopes those routes to the interface. IPv6 VPN DNS servers are
removed from the profile; if none remains, the connection fails with
`wireguard_ipv4_unavailable`. An IPv6 Stealth transport address fails with
`stealth_transport_failed`, and server names are resolved to IPv4 addresses
only. A server is not dialled through a NAT64 either: on a physical network
without IPv4, the connection fails.

Without the kill switch, this holds while connected. IPv6 is also blocked while
the application prepares a connection or waits before it prepares one again:
macOS then shows the VPN as connected although IPv4 traffic leaves in clear,
and the FuzeVPN window shows the real state. A connection that fails, or a
tunnel that ends, ends the session and this block.

## Local network

While connected without split tunnelling, or in exclude mode, the local network
is unreachable, except the local ranges typed in the exclusions or, with
**Local network access**, all of it. In include mode it stays reachable while
the tunnel is up, except a local range typed in the list; with the kill switch,
the standby blocks it like everything else.

**Local network access** excludes the same fixed list of local prefixes as
Windows, with or without the kill switch, in standby as in the tunnel:

```
10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16,
224.0.0.0/24, 239.0.0.0/8, 255.255.255.255/32,
fe80::/10, fc00::/7, ff01::/16, ff02::/16, ff03::/16, ff04::/16, ff05::/16
```

FuzeVPN does not use the macOS `excludeLocalNetworks` option, which exempts
whatever subnets the current network announces: a hostile network could
announce a subnet that covers Internet addresses and take that traffic out of
the tunnel.

macOS sends the excluded ranges to its primary network interface only, by
Apple's description of `enforceRoutes`. On a Mac connected to two networks
(Internet over Ethernet and a device over Wi-Fi, for example), the private
network of the second interface is therefore expected to stay out of reach
while the session runs, also when its range is typed in the exclusions.

Bonjour and mDNS are covered by `224.0.0.0/24` and `ff02::/16`. DHCP and
neighbour discovery never go through the tunnel interface.

## Split tunnelling

**Split tunneling** has the same settings and validation as on Windows: include
or exclude mode, at most 16 address ranges and 16 domains per list, the same
forbidden and reserved prefixes and names. An internationalized name is read as
a browser reads it (UTS #46), by the ICU library of the system: invisible
characters that came with a paste are removed or refused. AmneziaWG with split
tunnelling is refused, as on Windows.

The extension can restore a session whose routes differ from the saved
preferences. Its status confirms the routing mode and whether the plan has
exceptions. It does not identify individual destinations. While connected,
Settings shows the current coverage separately from **Settings for the next
connection**. The DNS warning follows the active inclusion mode. A session
that permits local network access alone can have exceptions even when both
lists are empty.

- **Address ranges** become the included or excluded routes of the tunnel
  settings, computed by the same subtraction and normalisation rules as the
  Windows service. A tunnel without IPv6 still takes the included IPv6 ranges
  and drops their traffic: they stay blocked. The window says so for as long as
  that tunnel runs, also after a reconnection and when it is opened over a
  running session.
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
  - in **exclude** mode, the extension keeps the answer, over UDP or TCP, for
    one second at most, while it adds its addresses (32 per answer at most) to
    the excluded routes. macOS can then reset connections in progress, also
    those of other applications, so these changes are grouped and spaced (four
    in a row, then one every five minutes); a name whose addresses get no route
    in time stays in the VPN and is excluded at one of its next lookups. An
    address that is outside the tunnel already (a listed range, the local
    network, an earlier answer) changes nothing, and a reconnection of the
    same session starts with the addresses found before it, 512 at most. Of
    1024 routes, those no answer has carried for the longest time leave when
    new ones need their place; an answer that carries one of them meanwhile
    also waits for the change, within the same second, so that its connections
    start inside the VPN and are not cut. Listed domains and their subdomains
    can also lead to addresses through CNAME, HTTPS or SVCB records. A later
    lookup of a target can add routes only while at least one chain from a
    listed domain or subdomain is still valid. Each link lasts as long as the
    DNS cache of macOS is expected to use it, because the system asks for the
    target by itself until then: its DNS TTL plus a quarter and two seconds,
    and at least 15 seconds (from Apple's published source, not measured on a
    Mac yet). A new set of records of that type replaces it earlier, and a
    link with a TTL of zero serves its own answer only. Time spent asleep
    counts. A clock adjustment backwards cannot extend the link in awake
    time. Expiry leaves installed IP routes in place. An address shared with
    other names (CDNs) is excluded for them too. A name pointing back to a
    listed domain cannot add its own addresses.
- The listed names themselves are also resolved, before the connection request
  completes (A and AAAA records asked to the VPN DNS servers through the
  tunnel, at most 32 addresses of each kind per domain and 1024 in total), and
  their addresses are routed for the applications that do not use the system
  resolver. Each round lasts at most six seconds and allows up to four
  attempts per name and address family. In include mode, unanswered questions
  resume at the next VPN DNS server after 5 seconds, 15 seconds, one minute,
  then every 5 minutes while the tunnel runs. Until an address is routed,
  those applications reach it outside the VPN. In exclude mode it stays in
  the VPN. With the kill switch in include mode, a connection keeps all
  traffic in the tunnel until the first resolution ends, so that none of
  these names is reached in clear before it has its routes. The connection
  fails and stays blocked if macOS then refuses the final routes.
- DNS stays in the VPN in exclude mode. In include mode the tunnel is not the
  primary network service: the listed domains and their subdomains are asked
  to the VPN DNS servers only; the other names are asked to them too, but macOS
  may turn to the resolvers of the physical network when they do not answer or
  answer with an error, also with the kill switch. This holds for every
  protocol, regardless of the stored **DNS protection** preference.
- Browsers with their own encrypted DNS, applications with their own resolver
  and encrypted-DNS configuration profiles do not use the VPN resolver: they
  bypass the ad blocker, and domain split tunnelling covers them only for the
  listed names, not their subdomains, at the addresses these names had when the
  extension resolved them. The extension answers that the VPN resolver offers no
  encrypted endpoint and gives no address for the canary domain of Firefox, so
  the browsers that decide by themselves keep the system resolver. A Firefox
  that already uses its automatic encrypted DNS only asks again one second or
  more after a change of network, and 15 seconds or more when it has just
  asked. Until then, in include mode, it can reach the subdomains of the
  listed domains outside the VPN, and it goes on using the addresses it
  learned. When the list must be strict, turn DNS over HTTPS off in Firefox.
- In include mode, an application that resolves a name on a physical interface
  it chooses, Wi-Fi for example, is answered by the resolver of that
  interface, in clear, also with the kill switch. For that application only
  the listed names use the VPN, at the addresses learned by the extension, not
  their subdomains. Browsers and ordinary lookups do not do this.
- The effect of iCloud Private Relay on the domains of include mode is not
  known: if Safari resolves a listed domain through it, the page would leave by
  Apple's relay instead of the VPN (see the
  [port status](porting-status.md#to-validate-on-a-mac)). It can be turned off
  in the iCloud settings of the Mac.
- Connections opened before the VPN started, addresses an application still
  remembers from before, and addresses a protocol hands over in its own data
  (SIP, or passive FTP without `EPSV`) are not steered by a domain. The
  substitute addresses of include mode stay valid when the tunnel is built
  again (wake, reconnection) with the same domains, address ranges and VPN DNS
  servers; after a Disconnect or a change of these, an application must look
  the name up again.
- With the kill switch, split tunnelling uses route enforcement instead of
  `includeAllNetworks` (see [kill switch on](#kill-switch-on)). While the
  tunnel is down, the standby blocks everything except the excluded address
  ranges and the local network of exclude mode; domain exclusions apply once
  connected. While the extension itself is not running, the traffic it would
  tunnel uses the normal network: the listed ranges and domains in include
  mode, everything but the exclusions in exclude mode.
- There is no per-application split tunnelling, as on Windows.

## DNS and WebRTC protections

Windows uses firewall rules. On macOS the network extension applies the VPN
routes to DNS and WebRTC (`PlatformFeatures.routeBasedLeakProtection`). The
settings explain this behaviour. There are no independent switches for these
two protections on macOS. A stored DNS preference can still change the local
OpenVPN profile, but that directive does not instruct the server to block DNS.

Traffic outside the VPN routes can include WebRTC and, in inclusion mode,
some DNS requests. FuzeVPN installs no content filter to block DNS ports 53
and 853 on excluded ranges. See [split tunnelling](#split-tunnelling).
At first authorization, no traffic is blocked while macOS waits for consent.
An interruption of the extension can also leave traffic outside the tunnel,
even with the kill switch. See [known limitations](#known-limitations).

## Known limitations

| Limitation | Details |
| --- | --- |
| Restart of the Mac | Traffic sent before the extension starts at boot is not guaranteed to be blocked; macOS has no boot-time filter for VPN applications. |
| Kill switch with split tunnelling | Blocking relies on the extension's network settings: while the extension is not running (a crash, its replacement by an update), traffic follows the normal routes. macOS normally starts it again on demand within seconds, but Apple does not guarantee it: with FuzeVPN closed, traffic could stay in clear, without a warning, until the next connection in FuzeVPN. |
| Kill switch without split tunnelling | macOS is expected to drop traffic itself while a session exists. While the extension is not running and until the on-demand rule brings a session back, this is not measured yet (see the [port status](porting-status.md#interval-without-an-extension)). |
| Wi-Fi with a sign-in page (captive portal) | With the kill switch, only the sign-in sheet that macOS opens by itself is expected to work: it stays outside the tunnel without split tunnelling, and is not checked yet with it. A portal that must be opened in a browser, or that asks again later, stays blocked: **Disconnect**, sign in to the network, then connect again. |
| Physical network without IPv4 | WireGuard, AmneziaWG and Stealth servers given by an IPv4 address are dialled through the NAT64 of the network, found with its DNS64 resolvers; not with **IPv4 only**, and not for OpenVPN servers. The address is chosen when a connection starts: after a move to a network without this NAT64, the next connection chooses again. |
| PPPoE or a modem on the Mac itself | The `ppp` link counts as the physical interface only when macOS lists no other one. Whether macOS then also lists the Ethernet interface under the link, which has no IPv4 address, is not checked on a Mac yet (see the [port status](porting-status.md#to-validate-on-a-mac)). If it does, FuzeVPN takes that one: OpenVPN and Stealth do not reach their server, a server given by name is not found and, with the kill switch, neither is the FuzeVPN service. A router that opens the link itself avoids this. |
| Split tunnelling turned on or off with the kill switch | The next connection restarts the session. Between the two sessions, normally for a second or two, traffic can follow the normal routes when split tunnelling is turned on. When it is turned off, macOS is expected to drop that traffic, which is not measured yet. |
| OpenVPN reconnection during the first lookup of included domains | With the kill switch and domains in include mode, a new OpenVPN connection can fail with a network protection error when OpenVPN has to reconnect (change of network, restart of the server) before this lookup has ended, six seconds at most: traffic stays blocked, nothing leaves in clear, and connecting again is enough. |
| Change of server from a dead OpenVPN tunnel | While an OpenVPN tunnel is shown connected but lets nothing through, a change of server is refused: the previous connection cannot be restored without the FuzeVPN service. The change works once OpenVPN has noticed the loss, or after a **Disconnect**. |
| Forwarded traffic | Virtual machines in bridged mode reach the network directly and bypass the VPN. NAT-mode virtual machines follow the host's routes, but those that use the DNS of the Mac, like the clients of Internet Sharing, probably cannot reach included domains: macOS is not expected to forward packets to their substitute addresses. Internet Sharing may not work while the kill switch is on. |
| Local network of a second interface | **Local network access** and the excluded ranges cover the networks reached through the primary interface of the Mac only (see [local network](#local-network)). |
| Apple device services | AirDrop, Continuity, Sidecar and Internet Sharing may not work while the kill switch is on. |
| Traffic macOS always exempts | With the kill switch and no split tunnelling (`includeAllNetworks`), macOS still keeps out of the tunnel network control traffic such as DHCP, captive portal negotiation, cellular-only services, companion devices such as an Apple Watch and, from macOS 14.4, communication with devices connected over USB or Wi-Fi, for example Xcode with an iPhone. Under `enforceRoutes` (with split tunnelling, or without the kill switch), the device-communication exemption does not apply: that traffic follows the tunnel's routes. |
| System Settings | macOS always lets the user disconnect the VPN from System Settings, the VPN menu or `scutil`; FuzeVPN treats it as an explicit Disconnect (see [turning FuzeVPN off outside the application](#turning-fuzevpn-off-outside-the-application)). Connecting from there works only with the kill switch and when no Disconnect came first; otherwise connect in the application. macOS may show the refused start. |
| Multiple users | All macOS accounts share one VPN configuration, extension and restore record. Logging out of macOS or switching users leaves the connection and its settings in place for everyone. The window identifies a connection from another account, hides its server and cannot show its exact split tunnelling list. That list is part of the shared configuration, also after a **Disconnect**: whether another account can read it there is not checked yet (see the [port status](porting-status.md#8-two-macos-accounts)). It checks ownership on each healthy tunnel observation, normally every four seconds. Automatic reconnect, cancellation, local device removal and **Sign out of account** cannot take over another account’s session. **Sign out and forget this device** can end another account’s connection when the window already showed it and the same session can still be verified. **Disconnect** can also release a saved rule or an unidentified session. When the window shows another account’s session with its identifier, a change of connection or routes before the command invalidates that choice. A **Disconnect** meant for a session of this account ends the one that runs, also when a recovery or the rule has just replaced it, and turns the rule off when none runs. The app checks the profile and active connection again before asking macOS to stop. While a session is starting or ending, it checks only the profile, unless the window had already identified another account’s session. These checks, saving the rule and stopping the VPN are separate operations. A simultaneous change from another desktop, including through Screen Sharing, can still race a system operation. A rule saved before a change was detected can already be off. |
| First Disconnect during a recovery | For another account’s session, while the extension recovers the connection by itself, or just after its session or its routes changed, the first **Disconnect** can be refused, because the session it was meant for has changed. The session goes on, although its on-demand rule may already be off: press **Disconnect** again, and once more if the recovery changes the session meanwhile. For a session of this account, one click is normally enough. It can still be refused, with the rule already off, when the extension stops and the rule starts it again during the click itself, or when the window could not identify the session: press **Disconnect** again. |
| Stop outside the application while it is closed | The application does not look up an earlier refusal by itself at launch, so that an old error does not turn protection off: it reads the last error only after a status notification (whether macOS sends one at launch remains to be checked, see the [port status](porting-status.md#to-validate-on-a-mac)). Without the kill switch, a stop made while the application is not running is not seen by it. With the kill switch, the extension keeps refusing on-demand's attempts, and the application sees the stop at the first one made while it runs. In both cases the connection at launch is not refused, unless another VPN configuration was enabled meanwhile; one that resumes a session the application saw running is refused by the extension (see [on-demand restore](#on-demand-restore)). |
| Stealth with the application closed for long | Only the application renews the access to the Stealth entries, which has an end date. When the Mac restarts, or the extension ends, after that date and before FuzeVPN was opened again, the extension replays the last access it received. If the server refuses it (not known yet, see the [port status](porting-status.md#to-validate-on-a-mac)), the attempts go on every 5 minutes and, with the kill switch, traffic stays blocked until FuzeVPN is opened, which can connect with a new access. **Open FuzeVPN at login** avoids the wait. |
| Frozen Stealth connection | When the network drops an established connection to a raw Stealth entry without closing it, macOS is expected to close it after about 75 seconds without an answer, and another one opens (not checked on a Mac yet). If a device on the path still acknowledges the data but no longer passes it on, only a change of network or a wake closes that connection: otherwise traffic stays blocked until the application, if it is open, connects again after about four minutes, or until a **Disconnect** and a new connection. |
| Stages | macOS never reports the Windows stages <!-- unreported-stages -->`adapter_pending` and `routes_apply`<!-- /unreported-stages -->. `adapter_create`, for AmneziaWG only, means that the extension could not find or use the `utun` interface of the tunnel. |
| Keychain | The items of the application survive its removal. **Sign out of account** deletes the session but keeps the WireGuard, AmneziaWG and OpenVPN keys, which stay on this Mac, bound to their account. **Sign out and forget this device** also revokes the device of the account signed in and deletes its keys; those of another account used on this Mac stay until that account does the same. Preferences stay in both cases. |
| Wrong date of the Mac | WireGuard servers leave without an answer a connection dated before the last one they accepted, and the API and OpenVPN refuse certificates out of their dates: after the clock went back, or while it is behind, WireGuard and Stealth may not reconnect. The window then says that the date seems wrong or that the clock went back, also while traffic is blocked. The kill switch has no exception for time servers: whether macOS can correct its clock while blocked is not yet checked on a Mac (see the [port status](porting-status.md#to-validate-on-a-mac)). A **Disconnect** gives it access again. |

## Recovering the network without the application

Without the application, removing the configuration is the sure way: neither
the on-demand rule nor `includeAllNetworks` outlives it, and the next
connection in FuzeVPN asks to add it again.

1. **System Settings → VPN**: click the info button next to **FuzeVPN** and
   choose **Remove Configuration…**. Turning **FuzeVPN** off there is an
   explicit disconnection too, but with the kill switch and no split
   tunnelling, macOS may keep dropping traffic until FuzeVPN is opened or the
   configuration removed.
2. Terminal:

   ```sh
   scutil --nc list                 # shows the FuzeVPN configuration and its state
   scutil --nc status "FuzeVPN"
   scutil --nc stop "FuzeVPN"
   ```

   `scutil --nc stop` does the same as turning FuzeVPN off in System
   Settings. With the kill switch on, the on-demand rule starts the session
   again at once and the extension refuses that start (see
   [turning FuzeVPN off outside the application](#turning-fuzevpn-off-outside-the-application));
   until the application turns the rule off, `scutil --nc status` may show
   the attempts. Removing the configuration (step 1) ends them.
3. Check the network extension:

   ```sh
   systemextensionsctl list
   ```

   The FuzeVPN extension is listed as `com.fuzevpn.app.tunnel` with its state
   (for example `[activated enabled]` or `[activated waiting for user]`).

## Removing FuzeVPN

1. Disconnect.
2. In the **macOS** section of the settings, choose **Uninstall network
   extension**. The application turns on-demand off, removes the VPN
   configuration and asks macOS to deactivate the extension; macOS may ask for confirmation. Once macOS accepts removal, FuzeVPN also
   removes its login item. If the result includes a warning about opening at
   login, check **System Settings → General → Login Items** and turn off
   FuzeVPN there. FuzeVPN asks for the extension again only when you connect.
   Without an account, the same removal action is at the bottom of the sign-in
   window.
3. To leave no VPN key in the Keychain, open the account window and choose
   **Sign out and forget this device**, once with each FuzeVPN account used on
   this Mac. **Sign out of account** keeps the keys, and nothing removes them
   once the application is gone.
4. Quit FuzeVPN and move it from Applications to the Trash.

If the application is deleted first, macOS asks to remove its system extension
when the application is moved to the Trash; remove the leftover VPN
configuration in **System Settings → VPN** as described above. Without split
tunnelling, a configuration left with the kill switch on and no extension can
keep traffic blocked until it is removed. Installing FuzeVPN again does not end
that by itself: macOS asks to allow the extension again. About 15 seconds after
the application sees the kill switch on with no session, the window says how to
allow the extension and, with automatic reconnection on, tries again by itself.
It offers **Disconnect**, which gives the network back without the extension
and without an account.

Developers with system extension developer mode can also run
`systemextensionsctl uninstall <Team ID> com.fuzevpn.app.tunnel`; on a normal
Mac this command requires System Integrity Protection to be disabled, so use
the steps above instead.
