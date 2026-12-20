// SPDX-License-Identifier: MPL-2.0
import 'package:fuzevpn_macos/core/models.dart';

/// Shared contract for local bridge doubles. WFP presence and its full IPv4
/// block are separate values, just as they are in the native lifecycle.
mixin NativeProtectionStatusFixture {
  // Only fixtures exercising the transport expose the embedded engine.
  Future<String?> stealthEngineVersion() async => null;

  bool appliedKillSwitch = true;
  bool ownedByAnotherUser = false;

  /// macOS: FuzeVPN was turned off outside the application. Reported only
  /// while no protection runs, as the runner does.
  bool stoppedOutsideApp = false;
  Future<bool> isNetworkProtectionActive();

  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final active = await isNetworkProtectionActive();
    return NetworkProtectionStatus(
      active: active,
      killSwitch: appliedKillSwitch,
      phase: active ? 'tunnel' : 'inactive',
      ownedByAnotherUser: ownedByAnotherUser,
      stoppedOutsideApp: stoppedOutsideApp && !active,
    );
  }
}
