// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

/// Shared contract for local bridge doubles. WFP presence and its full IPv4
/// block are separate values, just as they are in the native lifecycle.
mixin NativeProtectionStatusFixture {
  Future<void> disconnect();
  Future<void> disconnectOwnSession() => disconnect();
  Future<void> disconnectSharedSession({
    required bool onlyCurrentUser,
    String? expectedSessionGeneration,
  }) async {
    if (onlyCurrentUser && ownedByAnotherUser) {
      throw PlatformException(code: 'runtime_owned_by_another_user');
    }
    await disconnect();
  }

  Future<void> resetAmneziaWgIdentity({String? accountId}) async {}

  // Only fixtures exercising the transport expose the embedded engine.
  Future<String?> stealthEngineVersion() async => null;

  bool appliedKillSwitch = true;
  bool ownedByAnotherUser = false;

  /// macOS: FuzeVPN was turned off outside the application. Reported only
  /// while no protection runs, as the runner does.
  bool stoppedOutsideApp = false;
  Future<bool> isNetworkProtectionActive();
  Future<bool> isConnected();

  /// On Windows, the policy of a lost tunnel keeps its phase for a while. The
  /// macOS runner answers for the session: "tunnel" only while its tunnel is
  /// up, "prepared" for the rest of its life.
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final tunnel = !PlatformFeatures.isMacOS || await isConnected();
    final active =
        await isNetworkProtectionActive() ||
        (PlatformFeatures.isMacOS && tunnel);
    return NetworkProtectionStatus(
      active: active,
      killSwitch: appliedKillSwitch,
      killSwitchVerified: active && appliedKillSwitch,
      sessionGeneration: 'session',
      appliedSplitMode: 'off',
      hasRouteExceptions: false,
      phase: !active
          ? 'inactive'
          : tunnel
          ? 'tunnel'
          : 'prepared',
      ownedByAnotherUser: ownedByAnotherUser,
      stoppedOutsideApp: stoppedOutsideApp && !active,
    );
  }
}
