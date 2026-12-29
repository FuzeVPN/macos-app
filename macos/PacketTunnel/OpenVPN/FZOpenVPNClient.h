// SPDX-License-Identifier: MPL-2.0
//
// Objective-C interface of the OpenVPN 3 Core engine for the packet tunnel
// provider (OpenVpnController.swift). The implementation (FZOpenVPNClient.mm)
// converts the activation for the Core translation unit (FZOpenVPNCore.cpp),
// pumps the packets between the provider's packet flow and Core, and hands
// every tunnel configuration Core establishes back to Swift, which builds the
// Network Extension settings with the shared RoutePlanner.
//
// Nothing here carries a key, a profile or an address back to Swift except
// the tunnel addresses of FZOpenVPNTunnelPlan and the DNS replies of
// exchangeTunnelDns.

#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>

#if FUZE_WITH_OPENVPN

NS_ASSUME_NONNULL_BEGIN

/// Interface parameters of an established Core session. PUSH_REPLY has
/// already passed the activation network contract (addresses, routes,
/// resolvers) and the exclusion check when Swift receives this.
@interface FZOpenVPNTunnelPlan : NSObject
/// IPv4 interface address and the pushed prefix length (1...32).
@property (nonatomic, readonly, copy) NSString *ipv4Address;
@property (nonatomic, readonly) NSInteger ipv4PrefixLength;
/// IPv6 interface address, set only when `carriesIPv6`.
@property (nonatomic, readonly, copy, nullable) NSString *ipv6Address;
@property (nonatomic, readonly) NSInteger ipv6PrefixLength;
/// IPv6 crosses the tunnel: enabled by the activation, pushed, not blocked
/// by the profile and not excluded by IPv4 only. Otherwise the packet bridge
/// drops IPv6 in both directions.
@property (nonatomic, readonly) BOOL carriesIPv6;
/// Tunnel MTU (Core's value, 1500 when nothing was pushed).
@property (nonatomic, readonly) NSInteger mtu;

- (instancetype)init NS_UNAVAILABLE;
@end

/// Decoded `openvpn.importAndConnect` arguments (Windows
/// OpenVpnActivationInput). The Objective-C++ side re-validates everything,
/// split-tunnel policy included, with the ported Windows rules.
@interface FZOpenVPNActivation : NSObject
@property (nonatomic, copy) NSString *certificatePem;
@property (nonatomic, copy) NSString *caCertificatePem;
@property (nonatomic, copy) NSString *tlsCryptV2ClientKey;
@property (nonatomic, copy) NSString *endpoint;
@property (nonatomic, copy) NSString *address;
@property (nonatomic, copy) NSString *serverName;
@property (nonatomic, copy) NSArray<NSString *> *addresses;
@property (nonatomic, copy) NSArray<NSString *> *allowedIps;
@property (nonatomic, copy) NSArray<NSString *> *ciphers;
@property (nonatomic, copy) NSArray<NSString *> *dns;
@property (nonatomic) BOOL ipv6Enabled;
@property (nonatomic) BOOL remoteCertTlsServer;
@property (nonatomic) BOOL killSwitch;
@property (nonatomic) BOOL dnsProtection;
@property (nonatomic) BOOL webRtcProtection;
@property (nonatomic) BOOL ipv4Only;
/// "off", "exclude" or "include".
@property (nonatomic, copy) NSString *splitTunnelMode;
@property (nonatomic, copy) NSArray<NSString *> *splitTunnelRoutes;
@property (nonatomic, copy) NSArray<NSString *> *splitTunnelDomains;
@property (nonatomic) BOOL splitTunnelLan;
@end

/// Result of one connect attempt.
@interface FZOpenVPNOutcome : NSObject
@property (nonatomic, readonly) BOOL succeeded;
/// Failure code of the Windows vocabulary; empty on success.
@property (nonatomic, readonly, copy) NSString *code;
/// Optional "stage" detail of the failure.
@property (nonatomic, readonly, copy, nullable) NSString *stage;
/// The attempt went past profile validation (the previous session was or
/// may have been stopped).
@property (nonatomic, readonly) BOOL attemptStarted;
/// What Core did, as fields of the native trace (stage, last_event,
/// first_error, last_error, failure_before_stop, reconnects,
/// engine_connect_ms): fixed vocabulary and numbers. nil when Core was not
/// started.
@property (nonatomic, readonly, copy, nullable) NSDictionary<NSString *, NSString *> *attempt;

- (instancetype)init NS_UNAVAILABLE;
@end

/// Applies the settings of `plan` and calls `completion` once, with YES when
/// the system accepted them. Called on a Core thread, which waits for the
/// completion until the session is stopped: the handler bounds its answer.
typedef void (^FZOpenVPNSettingsHandler)(FZOpenVPNTunnelPlan *plan, void (^completion)(BOOL applied));
/// Core lost (NO) or regained (YES) its server after a successful connect.
typedef void (^FZOpenVPNHealthHandler)(BOOL healthy);
/// Attempt `generation` ended unexpectedly or refused a pushed option.
/// Refusals are also reported during startup and stop, before the next
/// willStart. Called on Core's worker thread. Never stop the client inline.
typedef void (^FZOpenVPNEndHandler)(NSString *code, uint64_t generation);
/// Index of the physical interface (0 when unknown).
typedef uint32_t (^FZOpenVPNInterfaceIndexProvider)(void);

/// One OpenVPN 3 Core client for the lifetime of the provider. Thread-safe:
/// connect and stop are serialized internally; the status accessors never
/// wait for a connect.
@interface FZOpenVPNClient : NSObject

- (instancetype)initWithPacketFlow:(NEPacketTunnelFlow *)packetFlow
                   settingsHandler:(FZOpenVPNSettingsHandler)settingsHandler
                     healthHandler:(FZOpenVPNHealthHandler)healthHandler
                        endHandler:(FZOpenVPNEndHandler)endHandler
            interfaceIndexProvider:(FZOpenVPNInterfaceIndexProvider)interfaceIndexProvider
    NS_SWIFT_NAME(init(packetFlow:settingsHandler:healthHandler:endHandler:interfaceIndexProvider:))
        NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// Windows RunOpenVpnConnectAttempt. Blocks for at most the 25 s connection
/// deadline plus the stop bounds. `privateKeyPem` is consumed: its bytes are
/// zeroed and its length set to 0 before this returns. `cancelRequested` is
/// polled every 100 ms while Core connects. `willStop` runs once the profile
/// is valid, before detaching the previous bridge. `willStart` runs once
/// the previous stop is confirmed. NO
/// fails the attempt with network_protection_failed.
- (FZOpenVPNOutcome *)connectWithActivation:(FZOpenVPNActivation *)activation
                              privateKeyPem:(NSMutableData *)privateKeyPem
                            cancelRequested:(BOOL (^)(void))cancelRequested
                                   willStop:(void (^)(void))willStop
                                  willStart:(BOOL (^)(void))willStart
    NS_SWIFT_NAME(connect(activation:privateKeyPem:cancelRequested:willStop:willStart:));

/// Full stop (20 s bound). nil when confirmed, else the failure code
/// (openvpn_stop_timeout).
- (nullable NSString *)stop NS_SWIFT_NAME(stop());

/// Stops attempt `generation` only; nil when confirmed or when another
/// attempt replaced it.
- (nullable NSString *)stopGeneration:(uint64_t)generation NS_SWIFT_NAME(stop(generation:));

/// Connected and committed (Windows OpenVpnCoreConnected).
@property (nonatomic, readonly, getter=isConnected) BOOL connected;
/// A Core client exists (running, connecting or not yet reclaimed).
@property (nonatomic, readonly, getter=isRunning) BOOL running;
/// Generation of the current or last attempt.
@property (nonatomic, readonly) uint64_t generation;

/// Latest worker snapshot of the transport counters (on connect and every
/// 500 ms while connected). NO when disconnected.
- (BOOL)trafficStatisticsReceived:(int64_t *)received
                             sent:(int64_t *)sent NS_SWIFT_NAME(trafficStatistics(received:sent:));

/// Coalesces wake and network changes for the next Core worker tick of this
/// session, including while reconnecting. Nothing without a committed worker.
- (void)reconnectTransport;

/// Re-applies the settings of the established tunnel through the settings
/// handler (split-tunnel domains learned new addresses) and waits. NO when no
/// tunnel is established or when the update was refused.
- (BOOL)reapplyTunnelSettings;

/// Gate of the split-tunnel domains (`fuze_split_open`) through which every
/// packet of the tunnel passes, -1 for none. Called by the settings handler,
/// before the first packet of these settings. The packets of a closed gate
/// are dropped.
- (void)useSplitGate:(int32_t)handle NS_SWIFT_NAME(useSplitGate(_:));

/// Sends one DNS message (`query`, 12 to 512 bytes) from the tunnel address
/// `source` to port 53 of `resolver` (numeric, same family) into the tunnel,
/// as if the system had sent it, and returns the reply from that resolver
/// to the same source port with the same ID; that reply never reaches the
/// packet flow. Several threads can ask at the same time (16 at most); blocks
/// for at most `timeoutMs` (5000 at most): never call it on the main queue.
/// nil without a reply, or when no tunnel carries the family.
- (nullable NSData *)exchangeTunnelDns:(NSData *)query
                                source:(NSString *)source
                              resolver:(NSString *)resolver
                            generation:(uint64_t)generation
                             timeoutMs:(uint32_t)timeoutMs
    NS_SWIFT_NAME(exchangeTunnelDns(_:source:resolver:generation:timeoutMs:));

/// Reconnections that Core made in the current or last attempt.
@property (nonatomic, readonly) uint32_t reconnects;

@end

NS_ASSUME_NONNULL_END

#endif  // FUZE_WITH_OPENVPN
