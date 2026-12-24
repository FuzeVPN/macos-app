// SPDX-License-Identifier: MPL-2.0
import '../core/models.dart';
import '../core/window_bridge.dart';

/// How this PC knows which VPN server holds its device.
enum DeviceServerEvidence {
  /// Only from this PC's own records, which another client may have outdated.
  recorded,

  /// The service named the server, or the server answered this device.
  confirmed,

  /// A request that can move the device was sent and nothing has confirmed
  /// its outcome: the device may be on either server.
  uncertain,
}

/// The account's devices as last read from the server, and this PC's own
/// binding among them. Owns the list, its loading state, the binding and the
/// epochs that tell whether a device snapshot is still current; the
/// requests themselves are made by [AppController], which checks the
/// session around them.
class DeviceRegistry {
  DeviceRegistry({required this._window});

  final WindowBridge _window;

  List<VpnDevice> devices = const [];
  int limit = 2;
  bool isLoading = false;
  bool reachable = true;
  String? revokingDeviceId;
  String? errorMessage;

  /// What a connection that needed the last refresh says when it got no
  /// answer because of the network.
  String? unreachableNotice;

  /// This PC's logical device on the account, as stored locally.
  String? currentDeviceId;

  /// A server binding kept in memory after the protected store refused it.
  String? unsavedDeviceId;

  /// The account this PC's device belongs to. It outlives the session, like
  /// the identity that enrolled the device.
  ({String accountId, String deviceId})? owner;

  /// How the server of this PC's device is known.
  DeviceServerEvidence serverEvidence = DeviceServerEvidence.recorded;

  /// The account on which a first WireGuard enrollment of this PC was sent
  /// without an answer: it may hold a device this PC does not know of.
  String? unansweredEnrollmentFor;

  /// The same for a first AmneziaWG enrollment, and the server it named.
  ({String accountId, Location location})? unansweredAmneziaWg;

  /// This PC's device, when the user asked to remove it and the request got
  /// no answer: the account may no longer hold it.
  String? unansweredRemoval;

  /// Ends with the requests in flight that can enroll or move this PC's
  /// device, whatever their outcome.
  Future<void> moving = Future.value();

  /// Bumped by each refresh: only the latest one may publish its result.
  int refreshEpoch = 0;

  /// Bumped by any change a device snapshot cannot reflect yet.
  int mutationEpoch = 0;

  Future<String>? _name;

  VpnDevice? get current =>
      devices.where((device) => device.deviceId == currentDeviceId).firstOrNull;

  bool isCurrent(VpnDevice device) => device.deviceId == currentDeviceId;

  /// The second most recently added device, which a device-limit dialog
  /// offers to replace.
  VpnDevice? get penultimate {
    if (devices.length < 2) return null;
    final ordered = [...devices]
      ..sort((first, second) {
        final firstDate =
            first.createdAt ?? DateTime.fromMillisecondsSinceEpoch(0);
        final secondDate =
            second.createdAt ?? DateTime.fromMillisecondsSinceEpoch(0);
        return firstDate.compareTo(secondDate);
      });
    return ordered[ordered.length - 2];
  }

  /// The same account and logical id can acquire a newer location or access
  /// state. Session validation alone cannot attest an older GET snapshot.
  void invalidateSnapshots() => mutationEpoch++;

  /// Records a new binding: earlier snapshots no longer describe it, and a
  /// forgotten or replaced binding no longer owes a protected-store write.
  void bind(String? value) {
    invalidateSnapshots();
    if (value != unsavedDeviceId) unsavedDeviceId = null;
    if (value != null) {
      unansweredEnrollmentFor = null;
      unansweredAmneziaWg = null;
    }
    if (value != currentDeviceId) {
      serverEvidence = DeviceServerEvidence.recorded;
      unansweredRemoval = null;
    }
    currentDeviceId = value;
  }

  void removeLocally(String deviceId) {
    devices = devices
        .where((item) => item.deviceId != deviceId)
        .toList(growable: false);
  }

  /// The name this PC enrolls under, read once from Windows.
  Future<String> name() => _name ??= _loadName();

  Future<String> _loadName() async {
    try {
      final name = (await _window.deviceName()).trim();
      if (name.isNotEmpty) return name;
    } catch (_) {
      // The native version bridge is informative; enrollment keeps a safe
      // fallback if an older runner or a test double does not expose it.
    }
    return WindowBridge.fallbackDeviceName;
  }
}
