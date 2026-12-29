// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/controller/app_preferences.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

const _switches = [
  PreferenceField.launch,
  PreferenceField.autoConnect,
  PreferenceField.notifications,
  PreferenceField.menuBar,
];

class _Record {
  _Record(this.field, this.stored);

  final PreferenceField field;
  bool stored;
  Completer<void>? readGate;
  bool refuseReads = false;
  final writes = <bool>[];
  final replies = <Completer<bool>>[];

  Future<bool> read(PreferenceField key) async {
    if (key != field) return false;
    final snapshot = stored;
    await readGate?.future;
    if (refuseReads) throw PlatformException(code: 'storage_access_denied');
    return snapshot;
  }

  Future<void> write(bool value) async {
    final reply = Completer<bool>();
    writes.add(value);
    replies.add(reply);
    if (!await reply.future) throw PlatformException(code: 'storage_error');
    stored = value;
  }

  AppPreferences open() => AppPreferences(
    store: _Store(this),
    window: _Window(this),
    notify: () {},
    isDisposed: () => false,
  );

  bool shown(AppPreferences preferences) => switch (field) {
    PreferenceField.launch => preferences.launchWithWindows,
    PreferenceField.autoConnect => preferences.autoConnectOnLaunch,
    PreferenceField.notifications => preferences.windowsNotificationsEnabled,
    PreferenceField.menuBar => preferences.menuBarIconVisible,
    _ => throw StateError(field.name),
  };

  Future<void> change(AppPreferences preferences, bool value) async {
    switch (field) {
      case PreferenceField.launch:
        await preferences.setLaunchWithWindows(value);
      case PreferenceField.autoConnect:
        await preferences.setAutoConnectOnLaunch(value);
      case PreferenceField.notifications:
        await preferences.setWindowsNotifications(value);
      case PreferenceField.menuBar:
        await preferences.setMenuBarIconVisible(value);
      default:
        throw StateError(field.name);
    }
  }
}

class _Store extends fixtures.ProbeStore {
  _Store(this.record);
  final _Record record;
  @override
  Future<bool> ipv4Only() async => false;
  @override
  Future<String?> autoConnectOnLaunch() async =>
      (await record.read(PreferenceField.autoConnect)).toString();
  @override
  Future<String?> menuBarIcon() async =>
      (await record.read(PreferenceField.menuBar)).toString();
  @override
  Future<String?> windowsNotifications() async =>
      (await record.read(PreferenceField.notifications)).toString();
  @override
  Future<void> saveAutoConnectOnLaunch(bool value) => record.write(value);
  @override
  Future<void> saveMenuBarIcon(bool value) => record.write(value);
  @override
  Future<void> saveWindowsNotifications(bool value) => record.write(value);
}

class _Window extends fixtures.ProbeWindow {
  _Window(this.record);
  final _Record record;
  @override
  Future<bool> isLaunchAtStartupEnabled() =>
      record.read(PreferenceField.launch);
  @override
  Future<void> setLaunchAtStartup(bool enabled) => record.write(enabled);
  @override
  Future<NotificationPermission?> notificationPermission() async =>
      NotificationPermission.granted;
  @override
  Future<NotificationPermission?> requestNotificationPermission() async =>
      NotificationPermission.granted;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final field in _switches) {
    for (final initial in [false, true]) {
      testWidgets(
        '${field.name} from $initial restores the last successful save',
        (tester) async {
          // Every combination of successes and refusals, including an older
          // success followed by two refused changes.
          for (final count in [2, 3]) {
            for (var mask = 0; mask < (1 << count); mask++) {
              final record = _Record(field, initial);
              final preferences = record.open();
              await preferences.load();
              expect(record.shown(preferences), initial);
              final taps = [!initial, initial, if (count == 3) !initial];
              final pending = <Future<void>>[];
              for (final value in taps) {
                pending.add(record.change(preferences, value));
                expect(record.shown(preferences), value);
                await tester.idle();
              }
              var durable = initial;
              for (var index = 0; index < count; index++) {
                expect(record.writes, taps.take(index + 1));
                final saved = (mask & (1 << index)) != 0;
                record.replies[index].complete(saved);
                if (saved) durable = taps[index];
                await tester.idle();
                if (index < count - 1) {
                  expect(record.shown(preferences), taps.last);
                  expect(preferences.preferenceError(field), isNull);
                }
              }
              await Future.wait(pending);
              final lastSaved = (mask & (1 << (count - 1))) != 0;
              expect(
                preferences.preferenceError(field),
                lastSaved ? isNull : isNotEmpty,
              );
              expect(record.stored, durable);
              expect(
                record.shown(preferences),
                field == PreferenceField.menuBar ? taps.last : durable,
              );
              final reopened = record.open();
              await reopened.load();
              expect(record.shown(reopened), durable);
              // A later successful retry clears the notice after any sequence.
              final retry = record.change(preferences, !durable);
              await tester.idle();
              record.replies.last.complete(true);
              await retry;
              expect(record.shown(preferences), !durable);
              expect(preferences.preferenceError(field), isNull);
            }
          }
        },
      );
    }

    testWidgets('${field.name} keeps a late startup read only as a fallback', (
      tester,
    ) async {
      for (final initial in [false, true]) {
        for (final loadFirst in [false, true]) {
          for (final saved in [false, true]) {
            final record = _Record(field, initial)
              ..readGate = Completer<void>();
            final preferences = record.open();
            final loading = preferences.load();
            await tester.idle();
            final edit = record.change(preferences, !initial);
            await tester.idle();
            if (loadFirst) {
              record.readGate!.complete();
              await loading;
              expect(record.shown(preferences), !initial);
            }
            record.replies.single.complete(saved);
            await edit;
            if (!loadFirst) {
              record.readGate!.complete();
              await loading;
            }
            expect(record.stored, saved ? !initial : initial);
            expect(
              record.shown(preferences),
              field == PreferenceField.menuBar ? !initial : record.stored,
            );
            expect(
              preferences.preferenceError(field),
              saved ? isNull : isNotEmpty,
            );
          }
        }
      }
    });
  }

  testWidgets('a failed reread and edit keep the last confirmed state', (
    tester,
  ) async {
    for (final field in _switches) {
      for (final initial in [false, true]) {
        final record = _Record(field, initial);
        final preferences = record.open();
        await preferences.load();
        record.refuseReads = true;
        await preferences.load();
        expect(record.shown(preferences), initial);
        final pending = record.change(preferences, !initial);
        await tester.idle();
        record.replies.single.complete(false);
        await pending;
        expect(
          record.shown(preferences),
          field == PreferenceField.menuBar ? !initial : initial,
        );
        expect(preferences.preferenceError(field), isNotEmpty);
      }
    }
  });

  for (final field in [PreferenceField.launch, PreferenceField.menuBar]) {
    testWidgets('an older ${field.name} read cannot undo a newer observation', (
      tester,
    ) async {
      final record = _Record(field, true);
      final preferences = record.open();
      final read = field == PreferenceField.launch
          ? preferences.refreshLaunchWithWindows
          : preferences.loadMenuBarIcon;
      final gate = record.readGate = Completer<void>();
      final first = read();
      await tester.idle();
      record
        ..readGate = null
        ..stored = false;
      await read();
      gate.complete();
      await first;
      expect(record.shown(preferences), isFalse);
    });
  }

  for (final (field, title) in [
    (PreferenceField.autoConnect, 'Connexion au démarrage'),
    (PreferenceField.notifications, 'Notifications macOS'),
  ]) {
    testWidgets('two refused taps 170 ms apart leave $title off', (
      tester,
    ) async {
      final record = _Record(field, false);
      final app = fixtures.makeController(
        store: _Store(record),
        window: _Window(record),
      );
      await app.initialize();
      app.section = AppSection.settings;
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      if (field == PreferenceField.autoConnect) {
        await tester.tap(
          find.byKey(const ValueKey('settings-category-connection')),
        );
        await tester.pumpAndSettle();
      }
      final toggle = find.widgetWithText(SwitchListTile, title);
      await tester.ensureVisible(toggle);
      await tester.pumpAndSettle();
      await tester.tap(toggle);
      await tester.pump(const Duration(milliseconds: 170));
      expect(tester.widget<SwitchListTile>(toggle).value, isTrue);
      await tester.tap(toggle);
      await tester.pump(const Duration(milliseconds: 140));
      record.replies.single.complete(false);
      await tester.pump(const Duration(milliseconds: 310));
      record.replies.last.complete(false);
      await tester.pumpAndSettle();
      expect(record.writes, [true, false]);
      expect(tester.widget<SwitchListTile>(toggle).value, isFalse);
      expect(find.text(app.preferenceError(field)!), findsOneWidget);
      expect(app.autoConnectOnLaunch, isFalse);
      expect(app.showsNotifications, isFalse);
      await tester.pumpWidget(const SizedBox());
      app.dispose();
    });
  }
}
