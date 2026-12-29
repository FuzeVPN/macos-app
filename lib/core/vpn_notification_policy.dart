// SPDX-License-Identifier: MPL-2.0
import 'models.dart';

enum VpnNotificationEvent {
  connected,
  unexpectedDisconnection,
  importantError,

  /// A connection or reconnection failed and the VPN's protections keep
  /// blocking Internet access (kill switch): the user must act.
  failedWhileBlocked,

  /// A connect was cancelled at the user's request (connection_cancelled)
  /// and the kill switch it prepared keeps blocking Internet access until
  /// the explicit Disconnect. Not a failure: reported calmly, since the
  /// window may be hidden.
  cancelledWhileBlocked,

  /// A requested stop left a tunnel running or could not be confirmed.
  stopFailed,

  /// A stop on purpose (Disconnect, sign-out) failed and the VPN's
  /// protections keep blocking Internet access: the user must try again.
  stopFailedWhileBlocked,
}

/// Keeps Windows notifications intentionally rare and predictable.
///
/// [intentional]: the VPN is being stopped on purpose (explicit Disconnect,
/// account sign-out, update installation, removal of this device). Its end
/// is never presented as an unexpected interruption. A stop that fails and
/// leaves Internet blocked is still reported, since the window may be hidden.
///
/// [cancelled]: the connect in progress was cancelled at the user's request
/// (connection_cancelled). A kill switch it leaves in place is reported as
/// [VpnNotificationEvent.cancelledWhileBlocked], never as a failure.
VpnNotificationEvent? vpnNotificationEventFor({
  required VpnStatus previous,
  required VpnStatus current,
  required bool initialized,
  required bool enabled,
  bool intentional = false,
  bool cancelled = false,
}) {
  if (!initialized || !enabled || previous == current) return null;
  if (intentional && previous == VpnStatus.disconnecting) {
    return switch (current) {
      VpnStatus.connected || VpnStatus.error => VpnNotificationEvent.stopFailed,
      VpnStatus.blocked => VpnNotificationEvent.stopFailedWhileBlocked,
      _ => null,
    };
  }
  if (current == VpnStatus.connected) {
    return VpnNotificationEvent.connected;
  }
  if (intentional) {
    if (current == VpnStatus.disconnected ||
        current == VpnStatus.disconnecting ||
        current == VpnStatus.blocked) {
      return null;
    }
  }
  if (previous == VpnStatus.connected &&
      (current == VpnStatus.disconnected || current == VpnStatus.blocked)) {
    return VpnNotificationEvent.unexpectedDisconnection;
  }
  if (current == VpnStatus.blocked &&
      (previous == VpnStatus.connecting || previous == VpnStatus.preparing)) {
    return cancelled
        ? VpnNotificationEvent.cancelledWhileBlocked
        : VpnNotificationEvent.failedWhileBlocked;
  }
  if (current == VpnStatus.error) {
    return VpnNotificationEvent.importantError;
  }
  return null;
}

/// Whether a stop on purpose has just ended ([intentional], as above): what
/// the last notification said, a connection or a stop that failed, is over.
/// After an unexpected interruption the last one still informs the user.
bool vpnNotificationIsOver({
  required VpnStatus previous,
  required VpnStatus current,
  required bool intentional,
}) =>
    intentional &&
    previous != VpnStatus.disconnected &&
    current == VpnStatus.disconnected;

/// The state badge drawn over the notification-area icon.
enum TrayIconBadge {
  none('none'),
  protected('protected'),
  pending('pending'),
  blocked('blocked'),
  alert('alert');

  const TrayIconBadge(this.channelValue);

  /// The value the tray plugin's setIconBadge method expects.
  final String channelValue;
}

/// What the notification-area icon shows: the user sees the state without
/// opening the window or hovering for the tooltip. A tunnel connected from
/// another account ([ofAnotherAccount]) has its settings, which this window
/// does not know: it is not shown as protecting this one.
TrayIconBadge trayIconBadgeFor({
  required VpnStatus status,
  required bool verificationPending,
  required bool initialized,
  bool ofAnotherAccount = false,
  bool limitedCoverage = false,
}) {
  if (verificationPending || !initialized) return TrayIconBadge.pending;
  return switch (status) {
    VpnStatus.connected when ofAnotherAccount || limitedCoverage =>
      TrayIconBadge.none,
    VpnStatus.connected => TrayIconBadge.protected,
    VpnStatus.preparing ||
    VpnStatus.connecting ||
    VpnStatus.disconnecting => TrayIconBadge.pending,
    VpnStatus.blocked => TrayIconBadge.blocked,
    VpnStatus.error => TrayIconBadge.alert,
    VpnStatus.disconnected => TrayIconBadge.none,
  };
}
