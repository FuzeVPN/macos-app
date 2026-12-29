// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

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

/// One protected record. A pending removal belongs to the account that
/// requested it. An absent device on a later authenticated list confirms it,
/// even if the DELETE answer was lost or the window was closed meanwhile.
class DeviceRemovals {
  final removed = <String>{};
  final pending = <String, String>{};
  // An unbound enrollment overlapped a removal. A response for another
  // device can disprove the overlap in this window. After a restart a
  // user request is required before that account can enroll again.
  final provisional = <String>{};
  bool unreadable = false;
  bool needsWrite = false;
  bool deferredReadable = false;
  final deferred = <String>{};
  Future<void> writes = Future.value();

  bool blocksEnrollment(String account) =>
      unreadable || removed.contains(account) || pending.containsKey(account);

  void load(String? value) {
    if (value == null) return;
    if (value.isEmpty) throw const FormatException();
    if (!value.startsWith('{')) {
      // Earlier versions stored a single account identifier.
      removed.add(value);
      return;
    }
    final record = jsonDecode(value);
    if (record is! Map ||
        record['version'] != 1 ||
        record['removed'] is! List ||
        record['pending'] is! Map) {
      throw const FormatException();
    }
    final accounts = List<String>.from(record['removed'] as List);
    final devices = Map<String, String>.from(record['pending'] as Map);
    if (accounts.any((s) => s.isEmpty) ||
        devices.entries.any((e) => e.key.isEmpty || e.value.isEmpty)) {
      throw const FormatException();
    }
    removed.addAll(accounts);
    pending.addAll(devices);
  }

  String? encode() {
    if (pending.isEmpty) {
      if (removed.isEmpty) return null;
      if (removed.length == 1 && !removed.single.startsWith('{')) {
        return removed.single;
      }
    }
    return jsonEncode({
      'version': 1,
      'removed': removed.toList(),
      'pending': pending,
    });
  }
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

  final removals = DeviceRemovals();

  /// Failure to read an identifier is not evidence that none is stored.
  bool bindingUnknown = false;
  ({String account, String device})? legacyBinding;
  Future<void>? cleanup;

  /// A delayed enrollment response cannot revive a confirmed revocation.
  final revokedAt = <(String, String), int>{};
  final uncertainRevocations = <(String, String), int>{};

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
    if (value != currentDeviceId) {
      serverEvidence = DeviceServerEvidence.recorded;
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
