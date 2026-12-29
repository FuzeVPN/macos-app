// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/automatic_network_memory.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';

import 'support/device_store.dart';

class _Network extends WindowBridge {
  String? id = 'wifi';
  Completer<String?>? pending;

  @override
  Future<String?> physicalNetworkId() async =>
      pending == null ? id : pending!.future;
}

class _Store extends SecureStore with FakeDeviceStore {
  String? removedDeviceAccountValue;
  @override
  Future<String?> removedDeviceAccount() async => removedDeviceAccountValue;
  @override
  Future<void> saveRemovedDeviceAccount(String value) async {
    removedDeviceAccountValue = value;
  }

  @override
  Future<void> clearRemovedDeviceAccount() async {
    removedDeviceAccountValue = null;
  }

  String? value;
  bool unavailable = false;

  @override
  Future<String?> automaticNetworkMemory() async {
    if (unavailable) throw StateError('read failed');
    return value;
  }

  @override
  Future<void> saveAutomaticNetworkMemory(String? value) async {
    if (unavailable) throw StateError('write failed');
    this.value = value;
  }
}

void main() {
  late _Network network;
  late _Store store;
  late DateTime now;
  late AutomaticNetworkMemory memory;

  AutomaticNetworkMemory launch() =>
      AutomaticNetworkMemory(window: network, store: store, now: () => now);

  setUp(() {
    network = _Network();
    store = _Store();
    now = DateTime.utc(2030);
    memory = launch();
  });

  test(
    'remembers only the first working step, including after relaunch',
    () async {
      expect(await memory.firstStep('a'), 0);
      await memory.remember('a', 1);
      memory = launch();
      expect(await memory.firstStep('a'), 1);
      await memory.remember('a', 2);
      expect(await memory.firstStep('a'), 2);
      expect(await memory.firstStep('b'), 0);
      expect(await memory.firstStep('a'), 2);
      await memory.remember('a', 0);
      expect(store.value, isNull);
    },
  );

  test(
    'a change of network forgets the old block, even when returning',
    () async {
      await memory.firstStep('a');
      await memory.remember('a', 2);
      network.id = 'mobile';
      expect(await memory.firstStep('a'), 0);
      network.id = 'wifi';
      expect(await memory.firstStep('a'), 0);
    },
  );

  test(
    'roaming during the attempt and missing network identity are safe',
    () async {
      await memory.firstStep('a');
      network.id = 'mobile';
      await memory.remember('a', 2);
      expect(store.value, isNull);
      network.id = null;
      expect(await memory.firstStep('a'), 0);
      network.id = 'wifi';
      await memory.remember('a', 1);
      expect(store.value, isNull);
    },
  );

  test('late evidence cannot replace a newer activation', () async {
    await memory.firstStep('a');
    final old = Completer<String?>();
    network.pending = old;
    final lateWrite = memory.remember('a', 1);
    network.pending = null;
    expect(await memory.firstStep('b'), 0);
    await memory.remember('b', 2);
    old.complete(network.id);
    await lateWrite;
    expect(await memory.firstStep('b'), 2);
  });

  test(
    'daily probe is not postponed by another success or clock rollback',
    () async {
      await memory.firstStep('a');
      await memory.remember('a', 1);
      now = now.add(const Duration(hours: 23));
      expect(await memory.firstStep('a'), 1);
      await memory.remember('a', 1);
      now = now.add(const Duration(hours: 1));
      expect(await memory.firstStep('a'), 0);
      await memory.remember('a', 2);
      now = now.subtract(const Duration(minutes: 1));
      expect(await memory.firstStep('a'), 0);
    },
  );

  test(
    'invalid records and storage failures cannot influence a connection',
    () async {
      await memory.firstStep('a');
      await memory.remember('a', 1);
      final record = jsonDecode(store.value!) as Map<String, dynamic>;
      store.value = jsonEncode({...record, 'step': 3});
      expect(await memory.firstStep('a'), 0);
      store.value = '{';
      expect(await memory.firstStep('a'), 0);
      store.unavailable = true;
      await memory.remember('a', 1);
      expect(await memory.firstStep('a'), 0);
    },
  );
}
