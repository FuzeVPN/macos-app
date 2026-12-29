// SPDX-License-Identifier: MPL-2.0
//
// C interface of libfuzeengine.a, the Go engine linked into the packet tunnel
// system extension: AmneziaWG v3.1 and plain WireGuard over the provider's
// utun (amneziawg-go), the Stealth relay (Xray-core), the tunnel checks, the
// DNS questions asked through the tunnel itself and the gate of the
// split-tunnel domains.
//
// This header is the contract. The Go sources include it in their cgo
// preamble (types and constants; api_darwin.go defines the functions) and
// header_test.go checks every prototype below against the //export
// functions, so the two cannot drift.
//
// Conventions:
// - A negative return value is one of the FUZE_E_* codes. Handles are >= 0,
//   unique for the process lifetime and never recycled.
// - Profiles are JSON byte buffers (not NUL-terminated), at most 65536
//   bytes. The engine copies them and clears its copy; the caller keeps
//   ownership of its buffer and should zero it after the call.
// - Every function is thread-safe. The *_start and *_stop functions,
//   fuze_stop_all and fuze_tunnel_dns_exchange block for a bounded time (a
//   tunnel start below one second, a relay start up to three port attempts,
//   a relay stop up to two seconds, a DNS exchange up to five seconds): call
//   them off the main thread. So does fuze_split_next, up to five seconds.
//   The others do not block.
// - The engine never formats addresses, keys, profile text or system error
//   strings into its log codes.

#ifndef FUZEVPN_FUZEENGINE_H
#define FUZEVPN_FUZEENGINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Return codes. The quoted names are the Windows helper's error strings,
// kept for diagnostics.
#define FUZE_OK 0
#define FUZE_E_INVALID_CONFIG (-1)  // "invalid_config": JSON, validation, version stamp, NULL argument
#define FUZE_E_ENGINE_CONFIG (-2)   // "engine_config": the engine rejected the configuration
#define FUZE_E_TUN (-3)             // "adapter_create": bad descriptor, not a utun, dup failed
#define FUZE_E_ENGINE_START (-4)    // "engine_start": the device did not come up
#define FUZE_E_ENGINE_STOPPED (-5)  // "engine_stopped": the device closed itself, or fuze_stop_all overtook a start
#define FUZE_E_ENGINE_STATS (-6)    // "engine_stats": no complete statistics for the configured peer
#define FUZE_E_NETWORK (-7)         // Stealth "network": no loopback port, dialer, Xray start; no DNS reply in time
#define FUZE_E_BUSY (-8)            // a tunnel or relay already exists; too many DNS questions in flight
#define FUZE_E_UNKNOWN_HANDLE (-9)  // no live tunnel, relay or split gate has this handle
#define FUZE_E_EXHAUSTED (-10)      // the handle counter reached INT32_MAX

// Results of a batch of routes (fuze_split_done).
#define FUZE_SPLIT_FAILED 0     // the routes are not in force
#define FUZE_SPLIT_ROUTED 1     // the settings were applied with the routes
#define FUZE_SPLIT_UNCHANGED 2  // the routes were in force already, or are not needed

// Log levels passed to the log callback.
#define FUZE_LOG_DEBUG 0
#define FUZE_LOG_INFO 1
#define FUZE_LOG_WARN 2
#define FUZE_LOG_ERROR 3

// Statistics of the running tunnel, filled by fuze_tunnel_status_get.
typedef struct {
  int64_t last_handshake_unix_sec;  // 0 = no handshake, session expired, interface down or sockets unavailable
  uint64_t rx_bytes;                // received from the configured peer only
  uint64_t tx_bytes;                // sent to the configured peer only
  int32_t probe_passed;             // AmneziaWG: 1 after the check passed, reset by Down or expiry. WireGuard: 0
  int32_t stopped_code;             // 0 while running, else FUZE_E_ENGINE_STOPPED
  uint64_t refused_sends;           // sends that failed since the start (no route, no socket), not in tx_bytes
  uint32_t last_handshake_nsec;     // nanoseconds within that second, 0 when there is no handshake
  uint64_t received_ip_packets;     // decrypted IP packets, including replies to tunnel solicitations
} fuze_tunnel_status;

// Log callback. `code` is a fixed ASCII code (see the list below), valid
// only during the call. Called from arbitrary threads, possibly at the same
// time; it must not block and must not call any fuze_* function.
//
// Codes: wg_tun_io, wg_config, wg_start, wg_bind, wg_send, wg_handshake,
// wg_engine_error (each at most once per device; wg_bind also each time the
// sockets cannot be opened again after a path change, with growing delays up
// to one minute); wg_loop (at most once per start and per path change: macOS
// sent a datagram of the device into its own tunnel, which drops it);
// awg_invalid_config, wg_invalid_config, tun_open_failed, probe_passed,
// tap_wake_failed (once per tunnel); split_table_full (once per split gate);
// split_panic (a gate failed on a packet, which is dropped; at most once per
// second);
// probe_dns_failed (debug, at most once per second);
// xray_error, xray_warning, xray_dial_refused (at most once per second);
// xray_bind_failed, xray_stop_timeout, xray_version_mismatch.
typedef void (*fuze_log_fn)(void *context, int32_t level, const char *code);

// Prototypes. The cgo build defines FUZEENGINE_CGO_PREAMBLE and declares the
// same functions itself (cgo prototypes carry no const qualifiers; the ABI is
// identical).
#ifndef FUZEENGINE_CGO_PREAMBLE

// Installs (or replaces) the log sink; NULL `fn` disables logging. Call it
// once at extension start, before any other function. `context` is passed
// back unchanged and must stay valid as long as the sink is installed.
void fuze_set_logger(void *context, fuze_log_fn fn);

// Returns a JSON object, to be released with fuze_free:
// {"engine":"fuzeengine","go":"go1.27.5","amneziawg":"3.1.20261116",
//  "awgProtocols":["3.1"],"xray":"26.11.9"}
// "xray" is null when this build does not carry the verified Xray-core
// (Stealth then refuses to start).
char *fuze_engine_info(void);

// Releases memory returned by this library (fuze_engine_info only).
void fuze_free(void *p);

// Starts AmneziaWG v3.1 on the provider's utun (`tun_fd` stays owned by the
// caller; the engine uses a duplicate). Profile: the AmneziaWG JSON
// (privateKey, addresses, dns, serverPublicKey, endpoint, allowedIps, mtu,
// persistentKeepaliveSeconds, parameters). Starts the tunnel check.
// `bound_if_index` is the physical interface (0: none known), used as in
// fuze_tunnel_path_changed, which replaces it.
// Returns a handle, or FUZE_E_INVALID_CONFIG, FUZE_E_ENGINE_CONFIG,
// FUZE_E_TUN, FUZE_E_ENGINE_START, FUZE_E_ENGINE_STOPPED, FUZE_E_BUSY,
// FUZE_E_EXHAUSTED. Never read the packet flow while a tunnel owns the utun.
int32_t fuze_awg_start(int32_t tun_fd, const uint8_t *profile, size_t len, uint32_t bound_if_index);

// Starts plain WireGuard (also behind the Stealth relay, with the endpoint
// "127.0.0.1:<relay port>"). Profile: privateKey, addresses, dns,
// serverPublicKey, endpoint (numeric "ip:port", IPv6 in brackets),
// allowedIps, persistentKeepaliveSeconds, and split, the handle of
// fuze_split_open, when the tunnel has split-tunnel domains: its packets then
// pass through that gate, even after its close. `bound_if_index` and the
// results are those of fuze_awg_start; FUZE_E_INVALID_CONFIG also when that
// gate is not open.
int32_t fuze_wg_start(int32_t tun_fd, const uint8_t *profile, size_t len, uint32_t bound_if_index);

// Reads the configured peer's statistics into `*out` (written on FUZE_OK
// only). Returns FUZE_OK, FUZE_E_ENGINE_STATS, FUZE_E_UNKNOWN_HANDLE, or
// FUZE_E_INVALID_CONFIG when `out` is NULL. After the device closed itself
// it returns FUZE_OK with the last counters and stopped_code set. A Down
// event or explicit session expiry invalidates the handshake and AmneziaWG
// check until renewed. The device stops if the interface stays down for 15 s.
int32_t fuze_tunnel_status_get(int32_t handle, fuze_tunnel_status *out);

// Sends one fixed DNS question to each profile resolver through the tunnel
// itself, without waiting; before the first handshake it also starts one.
// Replies are taken out before the utun and counted in received_ip_packets.
// Returns FUZE_OK or FUZE_E_UNKNOWN_HANDLE.
int32_t fuze_tunnel_solicit(int32_t handle);

// Sends one DNS message (`query`, 12 to 512 bytes) to port 53 of `resolver`
// (numeric text, one of the profile's resolvers) through the tunnel itself,
// from the tunnel address of its family, and waits at most `timeout_ms` (1
// to 5000) for the reply from that resolver to the same source port with
// the same ID; that reply never reaches the utun. Blocks: call it off the
// main thread. Returns the reply length (the reply is copied to `reply`),
// or FUZE_E_INVALID_CONFIG (an argument, a resolver outside the profile, no
// tunnel address of its family, a reply larger than `capacity`),
// FUZE_E_UNKNOWN_HANDLE, FUZE_E_ENGINE_STOPPED, FUZE_E_BUSY (too many
// questions in flight) or FUZE_E_NETWORK (no reply in time). Nothing is
// logged per question.
int32_t fuze_tunnel_dns_exchange(int32_t handle, const char *resolver, const uint8_t *query, size_t query_len,
                                 uint8_t *reply, size_t capacity, uint32_t timeout_ms);

// For a tunnel whose packets the engine does not carry (OpenVPN): builds the
// IPv4 or IPv6 UDP packet carrying `query` (12 to 512 bytes) from `source`
// (the tunnel address, numeric text) to port 53 of `resolver` (same
// family), from a random source port. Returns the packet length, or
// FUZE_E_INVALID_CONFIG. Pure: keeps no state.
int32_t fuze_dns_packet_build(const char *source, const char *resolver, const uint8_t *query, size_t query_len,
                              uint8_t *packet, size_t capacity);

// When `packet` is the reply to `question` (a packet of
// fuze_dns_packet_build), that is unfragmented UDP from the question's
// resolver port 53 to its source address and port, with its DNS ID: copies
// the DNS message to `reply` and returns its length. Returns 0 when it is
// not that reply or does not fit, FUZE_E_INVALID_CONFIG for a NULL argument
// or a question or packet that is empty or longer than 65535 bytes. Pure:
// never retains the buffers.
int32_t fuze_dns_packet_reply(const uint8_t *question, size_t question_len, const uint8_t *packet, size_t len,
                              uint8_t *reply, size_t capacity);

// After a default path change: opens the UDP sockets again, until that
// succeeds, and sends a keepalive with the current keypair, in the background.
// A handshake is sent too when the last one is two minutes old by the wall
// clock, and instead when it is three, since the server then dropped the
// session. `bound_if_index` is the physical interface (0: none known): the
// sockets are opened again pinned to it only if the tunnel then receives a
// datagram of its own device (wg_loop), until the next path change.
// Returns FUZE_OK or FUZE_E_UNKNOWN_HANDLE.
int32_t fuze_tunnel_path_changed(int32_t handle, uint32_t bound_if_index);

// The same after a wake of the Mac. Always requests a new handshake, subject
// to the device's five-second minimum between initiations. A session at or
// beyond the rejection interval by the wall clock is expired first, since the
// device's clock stops during sleep.
int32_t fuze_tunnel_woke(int32_t handle, uint32_t bound_if_index);

// Stops the tunnel (closes the engine's duplicate of the utun descriptor).
// Idempotent; an unknown handle is ignored.
void fuze_tunnel_stop(int32_t handle);

// Starts the Stealth relay from the Stealth JSON (address, port, type, uuid,
// serverName, publicKey, shortId, fingerprint, maxParallelConnections,
// endpoint, plus path and mode for XHTTP). `bound_if_index` pins the entry
// connections to that interface (0: not pinned) until
// fuze_stealth_path_changed replaces it. On success `*out_port`
// receives the loopback UDP port of the relay, which serves only the socket
// of the tunnel started with it as its endpoint. Returns a handle, or
// FUZE_E_INVALID_CONFIG (also for a missing version stamp or a NULL
// `out_port`), FUZE_E_NETWORK (also when the interface has no route to an IPv6
// entry), FUZE_E_ENGINE_STOPPED, FUZE_E_BUSY, FUZE_E_EXHAUSTED.
int32_t fuze_stealth_start(const uint8_t *profile, size_t len, uint32_t bound_if_index,
                           uint16_t *out_port);

// After a default path change or a wake: pins the relay's next entry
// connections to `bound_if_index` (0: not pinned) and closes the open ones
// and those being opened, pooled XHTTP connections included, so that the relay redials its entry
// over the new path with the next datagram. The relay, its loopback port
// and the tunnel behind it keep running; the relay never stops by itself,
// its failures show in the tunnel's statistics. Returns FUZE_OK or
// FUZE_E_UNKNOWN_HANDLE.
int32_t fuze_stealth_path_changed(int32_t handle, uint32_t bound_if_index);

// Stops the relay: refuses new connections, cancels its sessions, closes its
// connections and closes Xray within two seconds. Idempotent; an unknown
// handle is ignored.
void fuze_stealth_stop(int32_t handle);

// Opens the gate of the split-tunnel domains, in the place of the previous
// one. A listed domain covers its subdomains; the gate finds their addresses
// in the DNS answers of the VPN resolvers. Configuration (JSON):
//  - "mode": "include" or "exclude";
//  - "domains": lowercase, without a trailing dot;
//  - "resolvers": the VPN resolvers, numeric;
//  - "pool", include mode only: an IPv4 prefix (/16 to /18) of substitutes,
//    which the first tunnel settings route into the tunnel;
//  - "direct", include mode only: the prefixes whose addresses the answers
//    keep.
// In include mode the answers give substitutes of the pool, one for each real
// address, and the gate translates the packets both ways: no address needs a
// route of its own. A covered name gets no IPv6 address, and the answers do
// not tell that it is an alias (CNAME) of another one. Opened again with the
// same configuration, even after a close, an include gate gives and accepts
// the same substitutes until fuze_stop_all; the routes are told again. In
// exclude mode the gate keeps an answer until its addresses are routed
// (fuze_split_next), one second at most.
// A tunnel of fuze_wg_start names the gate in its profile; for a tunnel whose
// packets the engine does not carry (OpenVPN), see fuze_split_inbound.
// Returns a handle, or FUZE_E_INVALID_CONFIG or FUZE_E_EXHAUSTED.
int32_t fuze_split_open(const uint8_t *config, size_t len);

// Tells the gate that the provider routes `address` (numeric text) itself:
// into the tunnel in include mode, where connections to the real address are
// then left alone (call it before the settings that route it, and call
// fuze_split_done with their result to commit or cancel the reservations);
// outside it in exclude mode, where fuze_split_next no longer gives it
// (call it once the settings are in force). Returns FUZE_OK, FUZE_E_INVALID_CONFIG,
// FUZE_E_EXHAUSTED (full include table) or FUZE_E_UNKNOWN_HANDLE.
int32_t fuze_split_route(int32_t handle, const char *address);

// For a tunnel whose packets the engine does not carry: shows the gate a
// packet (1 to 65535 bytes) on its way to the system, or to the tunnel. The
// gate may rewrite it in place and returns the length to pass on, 0 when the
// packet stops here, or a FUZE_E_* code: do not pass the packet on. Use
// fuze_split_take for delayed answers in exclude mode and after each IPv4
// first fragment in include mode to drain out-of-order pieces.
// Never retains the buffer.
int32_t fuze_split_inbound(int32_t handle, uint8_t *packet, size_t len);
int32_t fuze_split_outbound(int32_t handle, uint8_t *packet, size_t len);

// Exclude mode: waits at most `timeout_ms` (up to 5000) for addresses to
// route outside the tunnel and writes them to `out` (at least 10368 bytes),
// one numeric address per line, not NUL-terminated. A line that starts with
// "-" is a replacement candidate, oldest first. Remove only as many in
// that order as needed to keep at most 1024 routes after filtering the new
// addresses. Call fuze_split_route for each route added by the settings
// before fuze_split_done, so both sides retire the same routes. Returns the
// length, 0 if none came or fuze_split_take has packets, FUZE_E_INVALID_CONFIG
// (also in include mode) or FUZE_E_UNKNOWN_HANDLE (closed: stop asking).
// Apply the batch, then call fuze_split_done before the next call: a batch
// without a result has failed. Until the first call, no answers are held.
int32_t fuze_split_next(int32_t handle, uint8_t *out, size_t capacity, uint32_t timeout_ms);

// In include mode FUZE_SPLIT_ROUTED commits the current reservations,
// any other result cancels them. In exclude mode ends the last batch of
// fuze_split_next and delivers its answers. Returns FUZE_OK or
// FUZE_E_UNKNOWN_HANDLE.
int32_t fuze_split_done(int32_t handle, int32_t result);

// Copies the next packet the gate hands over after fuze_split_inbound to
// `packet` (at least 65535 bytes), without waiting. Returns its length, 0
// when there is none, FUZE_E_INVALID_CONFIG or FUZE_E_UNKNOWN_HANDLE. Keep
// calling it while a batch is applied: an answer waits one second at most.
int32_t fuze_split_take(int32_t handle, uint8_t *packet, size_t capacity);

// Closes the gate: the answers it keeps are dropped and fuze_split_next
// returns. A tunnel started with it goes on translating in include mode.
// Idempotent; an unknown handle is ignored.
void fuze_split_close(int32_t handle);

// Stops every tunnel and relay, closes the split gate and forgets its
// substitutes (stopTunnel, provider teardown).
void fuze_stop_all(void);

#endif  // FUZEENGINE_CGO_PREAMBLE

#ifdef __cplusplus
}
#endif

#endif  // FUZEVPN_FUZEENGINE_H
