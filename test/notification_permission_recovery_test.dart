// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/controller/app_preferences.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Store extends fixtures.ProbeStore {
  bool stored = true;
  bool refuse = false;
  Duration delay = Duration.zero;

  @override
  Future<void> saveWindowsNotifications(bool value) async {
    if (delay != Duration.zero) await Future<void>.delayed(delay);
    if (refuse) throw PlatformException(code: 'storage_access_denied');
    stored = value;
  }
}

class _Window extends fixtures.ProbeWindow {
  var current = NotificationPermission.granted;
  Completer<NotificationPermission>? prompt;
  Completer<NotificationPermission>? nextRead;
  int reads = 0;
  int requests = 0;

  @override
  Future<NotificationPermission?> notificationPermission() async {
    reads++;
    final pending = nextRead;
    nextRead = null;
    return pending == null ? current : await pending.future;
  }

  @override
  Future<NotificationPermission?> requestNotificationPermission() async {
    requests++;
    return prompt == null ? current : await prompt!.future;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late _Store store;
  late _Window window;
  late AppController app;
  const field = PreferenceField.notifications;

  setUp(() {
    withHostPlatform(HostPlatform.macos);
    store = _Store();
    window = _Window();
    app = fixtures.makeController(store: store, window: window);
    addTearDown(app.dispose);
  });

  for (final decision in [
    NotificationPermission.denied,
    NotificationPermission.granted,
  ]) {
    final granted = decision == NotificationPermission.granted;
    final old = granted
        ? NotificationPermission.denied
        : NotificationPermission.granted;

    for (final refuse in [true, false]) {
      for (final delay in [230, 640]) {
        testWidgets(
          'resume at ${delay}ms, $decision, disabling refused: $refuse',
          (tester) async {
            expect(app.showsNotifications, isTrue);
            final pending = window.nextRead =
                Completer<NotificationPermission>();
            window.current = decision;
            final reading = app.refreshNotificationPermission();
            Timer(
              Duration(milliseconds: delay),
              () => pending.complete(decision),
            );
            await tester.pump(const Duration(milliseconds: 170));
            store
              ..refuse = refuse
              ..delay = const Duration(milliseconds: 310);
            final saving = app.setWindowsNotifications(false);
            await tester.idle();
            await tester.pump(const Duration(milliseconds: 500));
            await Future.wait([reading, saving]);
            await tester.idle();
            expect(store.stored, refuse);
            expect(app.windowsNotificationsEnabled, store.stored);
            expect(app.showsNotifications, refuse && granted);
            expect(window.requests, 0);
            expect(
              app.preferenceError(field),
              refuse ? contains('enregistrée') : isNull,
            );
            if (refuse) {
              window.current = old;
              await app.refreshNotificationPermission();
              expect(app.showsNotifications, !granted);
              expect(app.preferenceError(field), contains('enregistrée'));
              store
                ..refuse = false
                ..delay = Duration.zero;
              await app.setWindowsNotifications(false);
              expect(app.preferenceError(field), isNull);
            }
          },
        );
      }

      for (final resume in [true, false]) {
        testWidgets(
          'an outstanding prompt precedes a $decision reread, disable refused: $refuse, resume: $resume',
          (tester) async {
            app.windowsNotificationsEnabled = store.stored = false;
            final prompt = window.prompt = Completer<NotificationPermission>();
            final enabling = app.setWindowsNotifications(true);
            await tester.idle();
            expect(window.requests, 1);
            store.refuse = refuse;
            await app.setWindowsNotifications(false);
            final refreshing = resume
                ? app.refreshNotificationPermission()
                : null;
            await tester.idle();
            if (refuse) expect(window.reads, 0);
            window.current = decision;
            prompt.complete(old);
            await enabling;
            await refreshing;
            await tester.idle();
            expect(window.requests, 1);
            expect(store.stored, refuse);
            expect(app.showsNotifications, refuse && granted);
            expect(
              app.preferenceError(field),
              refuse ? contains('enregistrée') : isNull,
            );
          },
        );
      }
    }

    testWidgets(
      'a late read after refusal cannot replace a newer $decision choice',
      (tester) async {
        final pending = window.nextRead = Completer<NotificationPermission>();
        store.refuse = true;
        await app.setWindowsNotifications(false);
        expect(window.reads, 1);
        store.refuse = false;
        window.current = decision;
        await app.setWindowsNotifications(true);
        pending.complete(old);
        await tester.idle();
        expect(app.showsNotifications, granted);
        expect(
          app.preferenceError(field),
          granted ? null : AppPreferences.notificationsRefusedMessage,
        );
      },
    );
  }
}
