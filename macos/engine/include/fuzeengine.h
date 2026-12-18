// SPDX-License-Identifier: MPL-2.0
//
// C interface of libfuzeengine.a, the Go engine linked into the packet tunnel
// system extension: AmneziaWG v3.1 and plain WireGuard over the provider's
// utun (amneziawg-go), the Stealth relay (Xray-core), and the tunnel checks.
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
// - Every function is thread-safe. The *_start and *_stop functions and
//   fuze_stop_all block for a bounded time (a tunnel start below one
//   second, a relay start up to three port attempts, a relay stop up to two
//   seconds): call them off the main thread. The others do not block.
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
#define FUZE_E_NETWORK (-7)         // Stealth "network": no loopback port, dialer, Xray start
#define FUZE_E_BUSY (-8)            // a tunnel (or a Stealth relay) already exists
#define FUZE_E_UNKNOWN_HANDLE (-9)  // no live tunnel or relay has this handle
#define FUZE_E_EXHAUSTED (-10)      // the handle counter reached INT32_MAX

// Log levels passed to the log callback.
#define FUZE_LOG_DEBUG 0
#define FUZE_LOG_INFO 1
#define FUZE_LOG_WARN 2
#define FUZE_LOG_ERROR 3

// Statistics of the running tunnel, filled by fuze_tunnel_status_get.
typedef struct {
  int64_t last_handshake_unix_sec;  // 0 = no handshake yet (Unix seconds)
  uint64_t rx_bytes;                // received from the configured peer only
  uint64_t tx_bytes;                // sent to the configured peer only
  int32_t probe_passed;             // AmneziaWG: 1 once the tunnel check passed (sticky); WireGuard: 0
  int32_t stopped_code;             // 0 while running, else FUZE_E_ENGINE_STOPPED
} fuze_tunnel_status;

// Log callback. `code` is a fixed ASCII code (see the list below), valid
// only during the call. Called from arbitrary threads, possibly at the same
// time; it must not block and must not call any fuze_* function.
//
// Codes: wg_tun_io, wg_config, wg_start, wg_bind, wg_send, wg_handshake,
// wg_engine_error (each at most once per device); awg_invalid_config,
// wg_invalid_config, tun_open_failed, probe_passed (once per tunnel);
// probe_http_failed, probe_dns_failed (debug, at most once per second);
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
// {"engine":"fuzeengine","go":"go1.27.4","amneziawg":"3.1.20260814",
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
// Returns a handle, or FUZE_E_INVALID_CONFIG, FUZE_E_ENGINE_CONFIG,
// FUZE_E_TUN, FUZE_E_ENGINE_START, FUZE_E_ENGINE_STOPPED, FUZE_E_BUSY,
// FUZE_E_EXHAUSTED. Never read the packet flow while a tunnel owns the utun.
int32_t fuze_awg_start(int32_t tun_fd, const uint8_t *profile, size_t len);

// Starts plain WireGuard (also behind the Stealth relay, with the endpoint
// "127.0.0.1:<relay port>"). Profile: privateKey, addresses, dns,
// serverPublicKey, endpoint (numeric "ip:port", IPv6 in brackets),
// allowedIps, persistentKeepaliveSeconds. Same results as fuze_awg_start.
int32_t fuze_wg_start(int32_t tun_fd, const uint8_t *profile, size_t len);

// Reads the configured peer's statistics into `*out` (written on FUZE_OK
// only). Returns FUZE_OK, FUZE_E_ENGINE_STATS, FUZE_E_UNKNOWN_HANDLE, or
// FUZE_E_INVALID_CONFIG when `out` is NULL. After the device closed itself
// it returns FUZE_OK with the last counters and stopped_code set.
int32_t fuze_tunnel_status_get(int32_t handle, fuze_tunnel_status *out);

// Sends one fixed DNS question to each profile resolver through the utun
// (answers are ignored; only the counters qualify the path).
// Returns FUZE_OK or FUZE_E_UNKNOWN_HANDLE.
int32_t fuze_tunnel_solicit(int32_t handle);

// After a default path change or a wake: rebinds the UDP sockets and sends
// keepalives with the current keypair, in the background.
// Returns FUZE_OK or FUZE_E_UNKNOWN_HANDLE.
int32_t fuze_tunnel_path_changed(int32_t handle);

// Stops the tunnel (closes the engine's duplicate of the utun descriptor).
// Idempotent; an unknown handle is ignored.
void fuze_tunnel_stop(int32_t handle);

// Starts the Stealth relay from the Stealth JSON (address, port, type, uuid,
// serverName, publicKey, shortId, fingerprint, maxParallelConnections,
// endpoint, plus path and mode for XHTTP). `bound_if_index` pins the entry
// connections to that interface (0: not pinned). On success `*out_port`
// receives the loopback UDP port of the relay. Returns a handle, or
// FUZE_E_INVALID_CONFIG (also for a missing version stamp or a NULL
// `out_port`), FUZE_E_NETWORK, FUZE_E_ENGINE_STOPPED, FUZE_E_BUSY,
// FUZE_E_EXHAUSTED.
int32_t fuze_stealth_start(const uint8_t *profile, size_t len, uint32_t bound_if_index,
                           uint16_t *out_port);

// Returns 1 while the relay runs, 0 once it stopped by itself,
// FUZE_E_UNKNOWN_HANDLE for an unknown (or already stopped) handle.
int32_t fuze_stealth_alive(int32_t handle);

// Stops the relay: refuses new connections, cancels its sessions, closes its
// connections and closes Xray within two seconds. Idempotent; an unknown
// handle is ignored.
void fuze_stealth_stop(int32_t handle);

// Stops every tunnel and relay (stopTunnel, sleep, provider teardown).
void fuze_stop_all(void);

#endif  // FUZEENGINE_CGO_PREAMBLE

#ifdef __cplusplus
}
#endif

#endif  // FUZEVPN_FUZEENGINE_H
