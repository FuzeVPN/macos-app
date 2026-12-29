// SPDX-License-Identifier: MPL-2.0
import 'package:fuzevpn_macos/core/secure_store.dart';

/// Keep all owner reads and writes in the fixture, including in fake time
/// where an unmocked platform channel may never answer.
mixin FakeDeviceStore on SecureStore {
  Set<String> _deferred = {};

  @override
  Future<Set<String>> deferredDeviceRemovals() async => {..._deferred};

  @override
  Future<void> saveDeferredDeviceRemovals(Set<String> accounts) async {
    _deferred = {...accounts};
  }

  final _pending = <String, PendingDeviceEnrollment>{};
  bool failEnrollmentJournal = false;
  Future<void> Function()? afterEnrollmentWrite;

  @override
  Future<PendingDeviceEnrollment?> pendingDeviceEnrollment(
    String accountId,
  ) async => _pending[accountId];

  @override
  Future<PendingDeviceEnrollment?> beginDeviceEnrollment(
    String accountId,
    PendingDeviceEnrollment request,
  ) async {
    if (failEnrollmentJournal) throw StateError('Storage unavailable');
    final previous = _pending[accountId];
    _pending[accountId] ??= request;
    if (afterEnrollmentWrite case final callback?) {
      afterEnrollmentWrite = null;
      await callback();
    }
    return previous;
  }

  @override
  Future<void> clearDeviceEnrollment(String accountId) async {
    _pending.remove(accountId);
  }

  ({String accountId, String deviceId})? _owner;
  final _otherOwners = <String, String>{};

  @override
  Future<({String accountId, String deviceId})?> deviceOwner() async => _owner;

  @override
  Future<void> saveDeviceOwner({
    required String accountId,
    required String deviceId,
  }) async => _owner = (accountId: accountId, deviceId: deviceId);

  @override
  Future<void> clearDeviceOwner() async => _owner = null;

  @override
  Future<String?> changeDeviceOwner(
    String accountId, {
    required bool keepOthers,
  }) async {
    if (_owner case final previous?) {
      _otherOwners[previous.accountId] = previous.deviceId;
    }
    final device = _otherOwners.remove(accountId);
    _owner = device == null ? null : (accountId: accountId, deviceId: device);
    if (!keepOthers) _otherOwners.clear();
    return device;
  }
}
