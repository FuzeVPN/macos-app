// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';

import 'models.dart';
import 'platform_features.dart';
import 'split_tunnel.dart';
import 'traffic_statistics.dart';

/// OpenVPN private material never crosses this boundary. The CSR is public;
/// activation material is passed once to native code for encrypted import and
/// is deliberately not retained by this class.
class OpenVpnBridge {
  // Resolved per call: the name depends on the host (PlatformFeatures).
  static MethodChannel get _channel =>
      MethodChannel(PlatformFeatures.nativeChannel('openvpn'));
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

  Future<bool> isAvailable() async =>
      await _channel.invokeMethod<bool>('isAvailable') ?? false;

  Future<bool> isConnected() async =>
      await _channel.invokeMethod<bool>('isConnected') ?? false;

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

  /// macOS: the next prepare and connect calls are an automatic resume of
  /// the interface (`automaticResume`), not a request of the user. While
  /// FuzeVPN stays turned off outside the application, the runner refuses
  /// them with `connection_cancelled` and starts nothing. Set by the
  /// controller at the start of every connection command; never sent while
  /// false, so never on Windows.
  bool automaticResume = false;

  /// Arms the service-owned Windows network policy before any control-plane
  /// request or OpenVPN runtime operation. The native client promotes this
  /// policy to the real DCO interface once OpenVPN reports CONNECTED.
  Future<void> prepareNetworkProtection() =>
      _channel.invokeMethod<void>('prepareConnection', {
        'killSwitch': _killSwitch,
        'dnsProtection': _dnsProtection,
        'webRtcProtection': _webRtcProtection,
        'ipv4Only': _ipv4Only,
        ..._splitTunnel,
        if (automaticResume) 'automaticResume': true,
      });

  /// Reuses the last native configuration without a control-plane request.
  /// False means no configuration is available; failures remain exceptions.
  Future<bool> reconnect() async =>
      await _channel.invokeMethod<bool>('reconnect', {'ipv4Only': _ipv4Only}) ??
      false;

  Future<String> getOrCreateCsr({
    required String accountId,
    required String deviceId,
  }) async =>
      await _channel.invokeMethod<String>('getOrCreateCsr', {
        'accountId': accountId,
        'deviceId': deviceId,
      }) ??
      (throw StateError('CSR OpenVPN indisponible.'));

  /// Creates a separate pending P-256 identity for certificate renewal. The
  /// native layer swaps it in only after the replacement tunnel is connected.
  Future<String> renewCsr({
    required String accountId,
    required String deviceId,
  }) async =>
      await _channel.invokeMethod<String>('renewCsr', {
        'accountId': accountId,
        'deviceId': deviceId,
      }) ??
      (throw StateError('CSR OpenVPN indisponible.'));

  /// Included split-tunnel ranges the last successful [importAndConnect]
  /// could not route (no IPv6 in the tunnel, M9): the service keeps them
  /// blocked outside the tunnel. Empty otherwise.
  List<String> unroutedSplitTunnelRanges = const [];

  Future<void> importAndConnect(OpenVpnActivation activation) async {
    unroutedSplitTunnelRanges = const [];
    final result = await _channel.invokeMethod<Object?>('importAndConnect', {
      'certificatePem': activation.certificatePem,
      'caCertificatePem': activation.caCertificatePem,
      'tlsCryptV2ClientKey': activation.tlsCryptV2ClientKey,
      'endpoint': activation.endpoint,
      'dns': activation.dns,
      'address': activation.address,
      'addresses': activation.effectiveAddresses,
      'allowedIps': activation.allowedIps,
      'ipv6Enabled': activation.supportsIpv6,
      'serverName': activation.serverName,
      'remoteCertTlsServer': activation.remoteCertTlsServer,
      'ciphers': activation.ciphers,
      'killSwitch': _killSwitch,
      'dnsProtection': _dnsProtection,
      'webRtcProtection': _webRtcProtection,
      'ipv4Only': _ipv4Only,
      ..._splitTunnel,
      ...?activation.serverAuthorization?.channelArguments,
      if (automaticResume) 'automaticResume': true,
    });
    unroutedSplitTunnelRanges = unroutedSplitTunnelRangesFromReply(result);
  }

  Future<void> disconnect() => _channel.invokeMethod<void>('disconnect');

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

  /// Stops the old OpenVPN tunnel while retaining the prepared WFP policy for
  /// a server migration. Only an explicit Disconnect releases that policy.
  Future<void> suspendForMigration() =>
      _channel.invokeMethod<void>('suspendForMigration');

  /// Stops OpenVPN then deletes its encrypted profile, certificate and key.
  Future<void> deleteProfile() => _channel.invokeMethod<void>('deleteProfile');
}
