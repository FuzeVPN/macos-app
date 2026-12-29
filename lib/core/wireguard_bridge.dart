// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';

import 'amneziawg_models.dart';
import 'models.dart';
import 'platform_features.dart';
import 'split_tunnel.dart';
import 'traffic_statistics.dart';

/// The platform implementation (Windows service, macOS network extension)
/// belongs behind this bridge. Private keys stay in the native secure store
/// and are never returned to Dart.
class WireGuardBridge {
  // Resolved per call: the name depends on the host (PlatformFeatures).
  static MethodChannel get _channel =>
      MethodChannel(PlatformFeatures.nativeChannel('wireguard'));
  bool _killSwitch = true;
  bool _dnsProtection = true;
  bool _webRtcProtection = true;
  bool _ipv4Only = false;

  void configureNetworkProtection({
    required bool killSwitch,
    required bool dnsProtection,
    required bool webRtcProtection,
    bool ipv4Only = false,
  }) {
    _killSwitch = killSwitch;
    _dnsProtection = dnsProtection;
    _webRtcProtection = webRtcProtection;
    _ipv4Only = ipv4Only;
  }

  /// Split-tunnel arguments sent with both prepare and connect calls.
  Map<String, Object> _splitTunnel = const {};

  void configureSplitTunnel(SplitTunnelSettings settings) {
    _splitTunnel = settings.channelArguments;
  }

  /// Ensures the device identity is permanently bound to [accountId]. The
  /// native runner deletes a previous account's identity before making a new
  /// one, or on macOS keeps it for that account
  /// ([PlatformFeatures.identityPerAccount]); no key material crosses this
  /// call.
  Future<void> prepareIdentityForAccount(String accountId) => _channel
      .invokeMethod('prepareIdentityForAccount', {'accountId': accountId});

  /// Stops the previous tunnel, erases its identity and creates the
  /// replacement as one privileged native operation. This avoids exposing a
  /// half-reset state to Flutter when a revoked device is enrolled again.
  Future<void> recreateIdentityForAccount(String accountId) => _channel
      .invokeMethod('recreateIdentityForAccount', {'accountId': accountId});

  /// Generates the device identity inside the native WireGuard runtime when
  /// needed. Only the public key crosses the Dart boundary.
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      await _channel.invokeMethod<String>('getOrCreatePublicKey', {
        'accountId': accountId,
      }) ??
      (throw StateError('Clé publique WireGuard indisponible.'));

  Future<bool> isConnected() async =>
      await _channel.invokeMethod<bool>('isConnected') ?? false;

  Future<bool> isAmneziaWgAvailable() async =>
      await _channel.invokeMethod<bool>('isAmneziaWgAvailable') ?? false;

  Future<String?> stealthEngineVersion() =>
      _channel.invokeMethod<String>('stealthEngineVersion');

  Future<VpnProtocol?> activeProtocol() async =>
      switch (await _channel.invokeMethod<String>('activeProtocol')) {
        'wireguard' => VpnProtocol.wireGuard,
        'amneziawg' => VpnProtocol.amneziaWg,
        'stealth' => VpnProtocol.stealth,
        _ => null,
      };

  Future<String> getOrCreateAmneziaWgPublicKey(String accountId) async =>
      await _channel.invokeMethod<String>('getOrCreateAmneziaWgPublicKey', {
        'accountId': accountId,
      }) ??
      (throw PlatformException(code: 'key_unavailable'));

  Future<void> resetAmneziaWgIdentity({String? accountId}) =>
      _channel.invokeMethod<void>('resetAmneziaWgIdentity', {
        if (accountId != null) 'accountId': accountId,
      });

  Future<bool> isNetworkProtectionActive() async =>
      await _channel.invokeMethod<bool>('isNetworkProtectionActive') ?? false;

  /// Counters of the current tunnel, read passively: never starts a runtime.
  /// Null when no verified tunnel can be read.
  Future<TrafficStatistics?> trafficStatistics() async =>
      TrafficStatistics.fromChannel(
        await _channel.invokeMethod<Object?>('trafficStatistics'),
      );

  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final value = await _channel.invokeMapMethod<Object?, Object?>(
      'networkProtectionStatus',
    );
    if (value == null) throw const FormatException('État réseau absent.');
    return NetworkProtectionStatus.fromMap(value);
  }

  /// The service resolves only the fixed API hostname with its own bounded
  /// DNS transport; Windows' shared resolver is never granted a WFP bypass.
  /// Empty means the runner confirmed no runtime exists, so normal DNS can
  /// be used before login without starting a service. Unknown state or DNS
  /// failure with a runtime present MUST be an exception, never an empty list.
  ///
  /// The macOS network extension answers `127.0.0.1:<port>/<token>` while its
  /// kill switch blocks this application: a loopback relay to the API
  /// addresses it resolved itself (TLS stays end to end, see ApiClient). The
  /// token, sent first on each connection, is a secret.
  Future<List<String>> resolveApiAddresses() async {
    final addresses = await _channel.invokeListMethod<String>(
      'resolveApiAddresses',
    );
    if (addresses == null) {
      throw const FormatException('État du résolveur VPN inconnu.');
    }
    return addresses;
  }

  /// macOS: the next prepare and connect calls are an automatic resume of
  /// the interface (`automaticResume`), not a request of the user. While
  /// FuzeVPN stays turned off outside the application, the runner refuses
  /// them with `connection_cancelled` and starts nothing. Set by the
  /// controller at the start of every connection command; never sent while
  /// false, so never on Windows.
  bool automaticResume = false;

  /// Arms a fail-closed Windows network policy before the native tunnel
  /// service starts. The policy is promoted to the real WireGuard interface by
  /// [connect] once Windows exposes that interface.
  Future<void> prepareNetworkProtection() => _prepare(stealth: false);
  Future<void> prepareStealthConnection() => _prepare(stealth: true);

  Future<void> _prepare({required bool stealth}) =>
      _channel.invokeMethod('prepareConnection', {
        if (stealth) 'stealth': true,
        'killSwitch': _killSwitch,
        'dnsProtection': _dnsProtection,
        'webRtcProtection': _webRtcProtection,
        'ipv4Only': _ipv4Only,
        ..._splitTunnel,
        if (automaticResume) 'automaticResume': true,
      });

  Future<void> prepareAmneziaWgConnection() =>
      _channel.invokeMethod<void>('prepareAmneziaWgConnection', {
        'killSwitch': _killSwitch,
        'dnsProtection': _dnsProtection,
        'webRtcProtection': _webRtcProtection,
        'ipv4Only': _ipv4Only,
        if (automaticResume) 'automaticResume': true,
      });

  /// Reuses the last native configuration without a control-plane request.
  /// False means no configuration is available; failures remain exceptions.
  Future<bool> reconnect() async =>
      await _channel.invokeMethod<bool>('reconnect', {'ipv4Only': _ipv4Only}) ??
      false;

  /// Included split-tunnel ranges the last successful [connect] could not
  /// route (no IPv6 in the tunnel, M9): the service keeps them blocked
  /// outside the tunnel. Empty otherwise.
  List<String> unroutedSplitTunnelRanges = const [];

  Map<String, Object> _activation(DeviceConfiguration configuration) => {
    'deviceId': configuration.deviceId,
    'address': configuration.address,
    'addresses': configuration.effectiveAddresses,
    'dns': configuration.dns,
    'serverPublicKey': configuration.serverPublicKey,
    'endpoint': configuration.endpoint,
    'allowedIps': configuration.allowedIps,
    'killSwitch': _killSwitch,
    'dnsProtection': _dnsProtection,
    'webRtcProtection': _webRtcProtection,
    'ipv4Only': _ipv4Only,
    ..._splitTunnel,
    ...?configuration.serverAuthorization?.channelArguments,
    if (automaticResume) 'automaticResume': true,
  };

  Future<void> connect(DeviceConfiguration configuration) async {
    unroutedSplitTunnelRanges = const [];
    final result = await _channel.invokeMethod<Object?>(
      'connect',
      _activation(configuration),
    );
    unroutedSplitTunnelRanges = unroutedSplitTunnelRangesFromReply(result);
  }

  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) async {
    unroutedSplitTunnelRanges = const [];
    final result = await _channel.invokeMethod<Object?>('connectStealth', {
      ..._activation(configuration),
      'accountId': accountId,
      'clientPublicKey': clientPublicKey,
      'stealth': attempt,
    });
    unroutedSplitTunnelRanges = unroutedSplitTunnelRangesFromReply(result);
  }

  /// Hands the entries of a renewed Stealth access to the extension, for the
  /// connection it may start again without the interface. The running tunnel
  /// does not change ([PlatformFeatures.extensionKeepsConnection]).
  Future<void> renewStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required List<Map<String, Object>> entries,
  }) => _channel.invokeMethod<void>('renewStealth', {
    'accountId': accountId,
    'clientPublicKey': clientPublicKey,
    'deviceId': configuration.deviceId,
    'serverPublicKey': configuration.serverPublicKey,
    'entries': entries,
  });

  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) {
    // AmneziaWG has no split tunnel.
    unroutedSplitTunnelRanges = const [];
    return _channel.invokeMethod<void>('connectAmneziaWg', {
      ...configuration.channelArguments,
      'accountId': accountId,
      'killSwitch': _killSwitch,
      'dnsProtection': _dnsProtection,
      'webRtcProtection': _webRtcProtection,
      'ipv4Only': _ipv4Only,
      if (automaticResume) 'automaticResume': true,
    });
  }

  Future<void> disconnect() => _channel.invokeMethod('disconnect');

  /// macOS checks the owner again when the sign-out reaches the runner.
  Future<void> disconnectOwnSession() =>
      _channel.invokeMethod<void>('disconnect', {'onlyCurrentUser': true});

  /// macOS resolves the current family of its single VPN session. Preserve
  /// the owner and generation restrictions captured before any waits.
  Future<void> disconnectSharedSession({
    required bool onlyCurrentUser,
    String? expectedSessionGeneration,
  }) => _channel.invokeMethod<void>('disconnect', {
    'sharedSession': true,
    if (onlyCurrentUser) 'onlyCurrentUser': true,
    if (expectedSessionGeneration != null)
      'expectedSessionGeneration': expectedSessionGeneration,
  });

  /// Interrupts a connect in flight; the service answers it out of band.
  /// False when nothing was in flight or the native side cannot interrupt
  /// (portable copy, older service): the caller then waits as before.
  Future<bool> cancelConnect() async {
    try {
      final result = await _channel
          .invokeMethod<Object?>('cancelConnect')
          .timeout(const Duration(seconds: 3));
      return result is Map && result['cancelled'] == true;
    } catch (_) {
      return false;
    }
  }

  /// Stops the adapter without releasing the prepared WFP policy.
  Future<void> suspendForMigration() =>
      _channel.invokeMethod<void>('suspendForMigration');

  /// Stops the local tunnel, removes its restricted configuration, and erases
  /// the native-only WireGuard key pair and its account binding. No key
  /// material crosses into Dart.
  Future<void> resetIdentity() => _channel.invokeMethod('resetIdentity');
}
