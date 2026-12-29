// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

class _Store extends ProbeStore {
  _Store() {
    owner = (accountId: account.userId, deviceId: device.deviceId);
  }

  final appearance = Completer<void>();
  final security = Completer<void>();
  final saved = <String>[];
  bool refuseStar = false;
  bool failedRead = false;

  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<void> saveSelectedLocation(String value) async {
    await super.saveSelectedLocation(value);
    saved.add(value);
  }

  @override
  Future<List<String>> favoriteLocationIds() async {
    if (refuseStar && !failedRead) {
      failedRead = true;
      throw StateError('Storage unavailable');
    }
    return [source.id];
  }

  @override
  Future<void> saveFavoriteLocationIds(Iterable<String> values) async {
    await appearance.future;
    if (refuseStar) throw StateError('Storage unavailable');
  }

  @override
  Future<void> saveAppLanguage(String value) => appearance.future;
  @override
  Future<void> saveThemeMode(String value) => appearance.future;
  @override
  Future<void> saveSecuritySettings(SecuritySettings value) => security.future;
}

Future<void> _settle(WidgetTester tester, AppController app) async {
  for (var i = 0; i < 200 && app.isConnectionBusy; i++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
  await tester.pumpAndSettle();
  expect(app.isConnectionBusy, isFalse);
}

void main() {
  desktopPlatforms(() {
    for (final scenario in [
      'favorite',
      'refused favorite',
      'theme',
      'language',
      'automatic reconnect',
      'another write during the wait',
      'disconnect',
      'refused disconnect',
      'account change',
      'new selection',
      'same target selected again',
    ]) {
      testWidgets('a blocked server choice survives preference writes '
          '($scenario)', (tester) async {
        tester.view.devicePixelRatio = 1;
        tester.view.physicalSize = const Size(1280, 1000);
        addTearDown(tester.view.reset);
        final store = _Store()..refuseStar = scenario == 'refused favorite';
        final wg = ProbeWireGuard()..failConnect = true;
        final app = makeController(store: store, wg: wg);
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pumpAndSettle();
        expect(app.isInitialized, isTrue);
        unawaited(app.quickConnect());
        await _settle(tester, app);
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.canRetryWhileBlocked, isTrue);
        expect(wg.connectCalls, 1);
        wg.failConnect = false;

        app.selectSection(AppSection.locations);
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const ValueKey('location-search')),
          'Target',
        );
        await tester.pumpAndSettle();
        final row = find.byKey(const ValueKey('location-server-target'));
        store.selectionGate = Completer<void>();
        await tester.tap(row);
        await tester.pump(const Duration(milliseconds: 100));
        expect(store.selectionWriteStarted, isTrue);
        expect(app.selectedLocation, source);
        switch (scenario) {
          case 'language':
            unawaited(app.setLanguage(AppLanguage.english));
          case 'theme':
            unawaited(app.setTheme(ThemeMode.dark));
          case 'automatic reconnect':
            unawaited(app.setAutomaticReconnect(false));
          default:
            await tester.tap(
              find.descendant(of: row, matching: find.byType(IconButton)),
            );
        }
        store.selectionGate!.complete();
        await tester.pump(const Duration(milliseconds: 100));
        expect(store.saved, [target.id]);
        expect(app.selectedLocation, target);
        expect(app.isConnectionBusy, isTrue);
        expect(wg.connectCalls, 1);
        final stopping = scenario.endsWith('disconnect');
        final replacement = switch (scenario) {
          'new selection' => source,
          'same target selected again' => target,
          _ => null,
        };
        if (stopping) {
          wg.failDisconnect = scenario == 'refused disconnect';
          unawaited(app.disconnectVpn());
        } else if (scenario == 'account change') {
          app.profile = const UserProfile(
            userId: 'another-account',
            email: 'another@example.invalid',
            firstName: 'Another',
            emailVerified: true,
          );
        } else if (replacement != null) {
          // A newer choice can reserve its own write at the first idle
          // notification, before the original continuation runs.
          void chooseAgain() {
            if (app.isConnectionBusy) return;
            app.removeListener(chooseAgain);
            unawaited(app.prepareLocationChange(replacement));
          }

          app.addListener(chooseAgain);
        } else if (scenario == 'another write during the wait') {
          unawaited(app.setAutomaticReconnect(false));
        }
        store.appearance.complete();
        await tester.pump(const Duration(milliseconds: 100));
        if (scenario == 'another write during the wait') {
          expect(wg.connectCalls, 1);
          expect(app.isConnectionBusy, isTrue);
        }
        store.security.complete();
        await _settle(tester, app);
        if (stopping || scenario == 'account change' || replacement != null) {
          expect(wg.connectCalls, 1);
          expect(
            app.vpnStatus,
            scenario == 'disconnect'
                ? VpnStatus.disconnected
                : VpnStatus.blocked,
          );
          if (replacement != null) {
            expect(store.saved, [target.id, replacement.id]);
          }
        } else {
          expect(wg.connectCalls, 2);
          expect(app.tunnelLocationId, target.id);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(wg.disconnectCalls, 0);
          if (scenario == 'favorite') {
            expect(app.isFavoriteLocation(target), isTrue);
          }
          if (store.refuseStar) {
            expect(app.locationSettingsError, isNotEmpty);
            expect(app.favoriteLocationIds, {source.id});
          }
          if (scenario == 'theme') expect(app.themeMode, ThemeMode.dark);
          if (scenario == 'language') expect(app.language, AppLanguage.english);
          if (scenario == 'automatic reconnect' ||
              scenario == 'another write during the wait') {
            expect(app.automaticReconnectEnabled, isFalse);
          }
        }
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      });
    }
  });
}
