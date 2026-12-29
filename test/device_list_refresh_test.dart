// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/desktop_platforms.dart';
import 'support/device_server.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  Future<void> waitFor(WidgetTester tester, bool Function() ready) async {
    for (var tick = 0; tick < 200 && !ready(); tick++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    expect(ready(), isTrue);
    await tester.pumpAndSettle();
  }

  Future<AppController> launch(WidgetTester tester, DeviceLab h) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1080, 720);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final app = h.open();
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await waitFor(tester, () => app.isInitialized);
    app.language = AppLanguage.french;
    return app;
  }

  Future<void> tap(WidgetTester tester, Finder finder) async {
    await tester.ensureVisible(finder);
    await tester.tap(finder);
    await tester.pumpAndSettle();
  }

  // An open request can keep a progress indicator painting indefinitely.
  Future<void> tapWhileWaiting(WidgetTester tester, Finder finder) async {
    await tester.ensureVisible(finder);
    await tester.tap(finder);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
  }

  desktopPlatforms(() {
    for (final fromAccount in [true, false]) {
      for (final expired in [true, false]) {
        testWidgets('a second account action cannot supersede a removal '
            '(forget: $fromAccount, expired: $expired)', (tester) async {
          final h = DeviceLab();
          final response = Completer<void>();
          try {
            final app = await launch(tester, h);
            final id = h.computers.single.id;
            final account = find.byTooltip('Mon compte');
            final forget = find.byKey(const ValueKey('account-forget-device'));
            final signOut = find.text('Se déconnecter du compte');
            var requests = 0;
            h.server.beforeRequest['remove'] = () async {
              requests++;
              await response.future;
              throw expired
                  ? refusal(HttpStatus.unauthorized, 'unauthorized')
                  : refusal(HttpStatus.serviceUnavailable, 'server_error');
            };
            if (fromAccount) {
              await tap(tester, account);
              await tap(tester, forget);
              await tapWhileWaiting(
                tester,
                find.byKey(const ValueKey('account-forget-device-confirm')),
              );
            } else {
              app.selectSection(AppSection.devices);
              await tester.pumpAndSettle();
              await tap(tester, find.byKey(ValueKey('device-remove-$id')));
              await tapWhileWaiting(tester, find.text('Retirer'));
            }
            expect(requests, 1);
            await tapWhileWaiting(tester, account);
            await tapWhileWaiting(tester, signOut);
            expect(find.text('Se déconnecter du compte ?'), findsNothing);
            await tapWhileWaiting(tester, forget);
            expect(
              find.byKey(const ValueKey('account-forget-device-confirm')),
              findsNothing,
            );
            expect(app.isRemovingDevice, isTrue);
            expect(app.isSigningOut, isFalse);
            expect(tester.widget<OutlinedButton>(forget).onPressed, isNull);
            tester.view.physicalSize = const Size(640, 360);
            await tester.pump();
            response.complete();
            await tester.pumpAndSettle();
            await tester.pump(const Duration(seconds: 7));
            await tester.pumpAndSettle();
            expect(h.computers.single.id, id);
            expect(app.isRemovingDevice, isFalse);
            expect(app.profile, expired ? isNull : isNotNull);
            final notice = find.byKey(const ValueKey('account-forget-notice'));
            expect(notice, findsOneWidget);
            expect(
              find.descendant(
                of: notice,
                matching: find.textContaining(
                  'Cet appareil n’a pas pu être retiré.',
                ),
              ),
              findsOneWidget,
            );
            final close = find.descendant(
              of: notice,
              matching: find.text('Fermer'),
            );
            expect(close.hitTestable(), findsOneWidget);
            await tap(tester, close);
            expect(notice, findsNothing);
            if (expired) {
              expect(
                find.widgetWithText(FilledButton, 'Se connecter').hitTestable(),
                findsOneWidget,
              );
            } else {
              await tap(tester, forget);
              expect(
                find.byKey(const ValueKey('account-forget-device-confirm')),
                findsOneWidget,
              );
              await tap(tester, find.text('Annuler'));
              expect(h.computers.single.id, id);
            }
          } finally {
            if (!response.isCompleted) response.complete();
            await tester.pumpWidget(const SizedBox.shrink());
            h.close();
          }
        });
      }
    }

    for (final status in [
      HttpStatus.unauthorized,
      HttpStatus.forbidden,
      HttpStatus.serviceUnavailable,
    ]) {
      testWidgets('an AmneziaWG enrollment replay handles HTTP$status '
          'while the account is open', (tester) async {
        final h = DeviceLab();
        h.bridge.stealthVersion = null;
        h.store
          ..killSwitchSetting = false
          ..preference = 'amneziawg';
        final reply = Completer<void>();
        const request = 'create amneziawg source';
        try {
          final first = h.open();
          unawaited(first.initialize());
          await waitFor(tester, () => first.isInitialized);
          h.server.beforeAnswer[request] = () =>
              throw const HttpException('Lost');
          unawaited(first.quickConnect());
          await waitFor(tester, () => !first.isConnectionBusy);
          expect(first.currentDeviceId, isNull);
          expect(h.computers, hasLength(1));
          final pending = await h.store.pendingDeviceEnrollment(
            accountA.userId,
          );
          expect(pending, isNotNull);

          h.store.preference = 'wireguard';
          final app = await launch(tester, h);
          var replaying = false;
          h.server.beforeRequest[request] = () async {
            replaying = true;
            await reply.future;
            throw refusal(status, switch (status) {
              HttpStatus.unauthorized => 'unauthorized',
              HttpStatus.forbidden => 'subscription_required',
              _ => 'server_error',
            });
          };
          await tapWhileWaiting(
            tester,
            find.byKey(const ValueKey('connection-primary-action')),
          );
          expect(replaying, isTrue);
          await tapWhileWaiting(tester, find.byTooltip('Mon compte'));
          expect(find.text('Autorisé'), findsOneWidget);
          reply.complete();
          await waitFor(tester, () => !app.isConnectionBusy);
          expect(h.computers, hasLength(1));
          expect(h.bridge.attempts, isEmpty);
          expect(
            await h.store.pendingDeviceEnrollment(accountA.userId),
            pending,
          );
          if (status == HttpStatus.unauthorized) {
            expect(app.profile, isNull);
            expect(find.text('Autorisé'), findsNothing);
            expect(
              find.widgetWithText(FilledButton, 'Se connecter'),
              findsOneWidget,
            );
          } else if (status == HttpStatus.forbidden) {
            expect(app.profile, accountA);
            expect(find.text('Autorisé'), findsNothing);
            expect(
              app.deviceEnrollmentIssue?.kind,
              DeviceEnrollmentIssueKind.subscriptionRequired,
            );
            expect(app.subscriptionErrorMessage, 'Abonnement requis');
            await tap(
              tester,
              find.byKey(const ValueKey('account-subscription-retry')),
            );
            expect(find.text('Autorisé'), findsOneWidget);
            expect(app.deviceEnrollmentIssue, isNull);
          } else {
            expect(app.profile, accountA);
            expect(app.subscriptionErrorMessage, isNull);
            expect(app.vpnStatus, VpnStatus.error);
            expect(find.text('Autorisé'), findsOneWidget);
          }
        } finally {
          if (!reply.isCompleted) reply.complete();
          await tester.pumpWidget(const SizedBox.shrink());
          h.close();
        }
      });
    }

    for (final forget in [false, true]) {
      testWidgets('a refused removal stays visible above sign-in '
          '(forget: $forget)', (tester) async {
        final h = DeviceLab();
        try {
          final app = await launch(tester, h);
          final id = h.computers.single.id;
          h.server.beforeRequest['remove'] = () =>
              throw refusal(HttpStatus.unauthorized, 'unauthorized');
          if (forget) {
            await tap(tester, find.byTooltip('Mon compte'));
            await tap(
              tester,
              find.byKey(const ValueKey('account-forget-device')),
            );
            await tap(
              tester,
              find.byKey(const ValueKey('account-forget-device-confirm')),
            );
          } else {
            tester.view.physicalSize = const Size(640, 360);
            app.selectSection(AppSection.devices);
            await tester.pumpAndSettle();
            await tap(tester, find.byKey(ValueKey('device-remove-$id')));
            await tap(tester, find.text('Retirer'));
          }
          expect(app.profile, isNull);
          expect(h.computers.single.id, id);
          await tester.pump(const Duration(seconds: 6));
          await tester.pumpAndSettle();
          final notice = find.byKey(const ValueKey('account-forget-notice'));
          expect(
            find.descendant(
              of: notice,
              matching: find.textContaining(
                'Cet appareil n’a pas pu être retiré.',
              ),
            ),
            findsOneWidget,
          );
          final close = find.descendant(
            of: notice,
            matching: find.text('Fermer'),
          );
          expect(close.hitTestable(), findsOneWidget);
          await tap(tester, close);
          final signIn = find.widgetWithText(FilledButton, 'Se connecter');
          expect(signIn.hitTestable(), findsOneWidget);
          await tester.enterText(find.byType(TextField).first, accountB.email);
          await tester.enterText(find.byType(TextField).last, 'synthetic');
          await tap(tester, signIn);
          expect(app.profile, accountB);
          expect(find.byType(AlertDialog), findsNothing);
          expect(h.server.requests, isNot(contains('remove')));
          expect(h.server.accounts.any((device) => device.id == id), isTrue);
        } finally {
          await tester.pumpWidget(const SizedBox.shrink());
          h.close();
        }
      });
    }

    testWidgets('a delayed sign-in after tray disconnect leaves the removal '
        'failure visible', (tester) async {
      final h = DeviceLab();
      try {
        final app = await launch(tester, h);
        final id = h.computers.single.id;
        unawaited(app.quickConnect());
        await waitFor(tester, () => !app.isConnectionBusy);
        expect(app.vpnStatus, VpnStatus.connected);
        h.server.beforeRequest['remove'] = () =>
            throw refusal(HttpStatus.unauthorized, 'unauthorized');
        app.selectSection(AppSection.devices);
        await tester.pumpAndSettle();
        await tap(tester, find.byKey(ValueKey('device-remove-$id')));
        await tap(tester, find.text('Retirer'));
        expect(app.profile, isNull);
        expect(app.requiresExplicitDisconnect, isTrue);
        expect(h.computers.single.id, id);
        final close = find.descendant(
          of: find.byKey(const ValueKey('account-forget-notice')),
          matching: find.text('Fermer'),
        );
        expect(close.hitTestable(), findsOneWidget);
        unawaited(app.disconnectVpn());
        await waitFor(tester, () => !app.isConnectionBusy);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(close.hitTestable(), findsOneWidget);
        await tap(tester, close);
        expect(
          find.widgetWithText(FilledButton, 'Se connecter').hitTestable(),
          findsOneWidget,
        );
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        h.close();
      }
    });

    for (final cancel in [false, true]) {
      testWidgets('the account panel cannot reuse cached access after a '
          'shared preflight (cancel: $cancel)', (tester) async {
        final h = DeviceLab();
        h.bridge.stealthVersion = null;
        h.store.preference = 'wireguard';
        final response = Completer<void>();
        try {
          final app = await launch(tester, h);
          final account = find.byTooltip('Mon compte');
          await tap(tester, account);
          expect(find.text('Autorisé'), findsOneWidget);
          await tap(tester, find.text('Fermer'));
          h.server.beforeRequest['subscription'] = () async {
            await response.future;
            if (!cancel) {
              throw refusal(HttpStatus.forbidden, 'subscription_required');
            }
            h.server.subscribed = false;
          };
          final primary = find.byKey(
            const ValueKey('connection-primary-action'),
          );
          await tester.tap(primary);
          await tester.pump();
          await tester.pump(const Duration(milliseconds: 500));
          expect(app.isLoadingSubscription, isTrue);
          if (cancel) await tester.tap(primary);
          await tester.tap(account);
          await tester.pump();
          await tester.pump(const Duration(milliseconds: 500));
          expect(find.text('Chargement de l’abonnement…'), findsOneWidget);
          expect(h.server.subscriptionReads, 2);
          response.complete();
          await tester.pumpAndSettle();
          expect(app.isLoadingSubscription, isFalse);
          expect(find.text('Autorisé'), findsNothing);
          expect(find.text('Actif'), findsNothing);
          expect(
            app.vpnStatus,
            cancel ? VpnStatus.disconnected : VpnStatus.error,
          );
          expect(
            app.deviceEnrollmentIssue?.kind,
            cancel ? null : DeviceEnrollmentIssueKind.subscriptionRequired,
          );
          final retry = find.byKey(
            const ValueKey('account-subscription-retry'),
          );
          h.server.beforeRequest['subscription'] = () =>
              throw refusal(HttpStatus.forbidden, 'subscription_required');
          await tap(tester, retry);
          expect(
            find.descendant(
              of: find.byKey(const ValueKey('account-subscription-panel')),
              matching: find.text('Abonnement requis'),
            ),
            findsOneWidget,
          );
          expect(find.text('Autorisé'), findsNothing);
          h.server.subscribed = true;
          await tap(tester, retry);
          expect(h.server.subscriptionReads, 4);
          expect(find.text('Autorisé'), findsOneWidget);
          await tap(tester, find.text('Fermer'));
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(app.deviceEnrollmentIssue, isNull);
          expect(find.text('Abonnement requis'), findsNothing);
          expect(h.bridge.attempts, isEmpty);
        } finally {
          if (!response.isCompleted) response.complete();
          await tester.pumpWidget(const SizedBox.shrink());
          h.close();
        }
      });
    }

    test('an enrollment refusal supersedes an earlier panel refresh, '
        'and a later grant survives a pending disconnect', () async {
      final h = DeviceLab();
      addTearDown(h.close);
      h.bridge.stealthVersion = null;
      h.store.preference = 'wireguard';
      final app = h.open();
      await app.initialize();
      final registration = Completer<void>();
      h.server.beforeRequest['register source'] = () async {
        await registration.future;
        throw refusal(HttpStatus.forbidden, 'subscription_required');
      };
      final connecting = app.quickConnect();
      await pumpEventQueue(times: 200);
      expect(h.server.subscriptionReads, 1);
      final oldRead = Completer<void>();
      h.server.beforeRequest['subscription'] = () => oldRead.future;
      final refreshing = app.refreshSubscription();
      await pumpEventQueue();
      expect(h.server.subscriptionReads, 2);
      registration.complete();
      await connecting;
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.isLoadingSubscription, isFalse);
      expect(app.subscriptionErrorMessage, 'Abonnement requis');
      oldRead.complete();
      await refreshing;
      expect(app.subscriptionErrorMessage, 'Abonnement requis');
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.subscriptionRequired,
      );
      final stop = h.bridge.disconnectGate = Completer<void>();
      final stopping = app.disconnectVpn();
      await pumpEventQueue();
      expect(app.vpnStatus, VpnStatus.disconnecting);
      await app.refreshSubscription();
      expect(h.server.subscriptionReads, 3);
      expect(app.deviceEnrollmentIssue, isNull);
      expect(app.subscriptionErrorMessage, isNull);
      stop.complete();
      await stopping;
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(app.deviceEnrollmentIssue, isNull);
      expect(h.bridge.attempts, isEmpty);
    });

    testWidgets('Devices opened during background enrollment shows this PC', (
      tester,
    ) async {
      final h = DeviceLab();
      final response = Completer<void>();
      h.server.beforeAnswer['register source'] = () => response.future;
      try {
        final app = await launch(tester, h);
        app.selectSection(AppSection.devices);
        await tester.pumpAndSettle();
        expect(app.currentDeviceId, isNull);
        expect(find.text('Aucun appareil VPN'), findsOneWidget);
        final id = h.computers.single.id;
        response.complete();
        await tester.pumpAndSettle();
        expect(app.currentDeviceId, id);
        expect(find.byKey(ValueKey('device-row-$id')), findsOneWidget);
        expect(find.text('Appareils : 1 / 5'), findsOneWidget);
        expect(h.server.deviceReads, 2);
        expect(h.bridge.attempts, isEmpty);
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        h.close();
      }
    });

    testWidgets('a place freed remotely restores Retry without disconnecting', (
      tester,
    ) async {
      final h = DeviceLab();
      h.server
        ..limit = 1
        ..addOtherComputer();
      try {
        final app = await launch(tester, h);
        await app.quickConnect();
        await tester.pumpAndSettle();
        expect(app.vpnStatus, VpnStatus.blocked);
        const limit = DeviceEnrollmentIssueKind.deviceLimit;
        expect(app.deviceEnrollmentIssue?.kind, limit);
        app.selectSection(AppSection.devices);
        await app.refreshDevices();
        expect(app.deviceEnrollmentIssue?.kind, limit);

        h.server.removeDevice(app.devices.single.deviceId);
        h.server.beforeRequest['devices'] = () =>
            throw const HttpException('Unavailable');
        await app.refreshDevices();
        expect(app.devicesReachable, isFalse);
        expect(app.deviceEnrollmentIssue?.kind, limit);

        await app.refreshDevices();
        await tester.pumpAndSettle();
        expect(find.text('Places disponibles : 1'), findsOneWidget);
        app.selectSection(AppSection.connection);
        await tester.pumpAndSettle();
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(find.text('Gérer mes appareils'), findsNothing);
        final retry = find.text('Réessayer');
        expect(retry, findsOneWidget);
        await tester.ensureVisible(retry);
        await tester.tap(retry);
        await waitFor(tester, () => !app.isConnectionBusy);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(h.bridge.disconnectCalls, 0);
        expect(h.openVpn.disconnectCalls, 0);
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        h.close();
      }
    });

    testWidgets('removing another device keeps the subscription action', (
      tester,
    ) async {
      final h = DeviceLab();
      h.server
        ..subscribed = false
        ..addOtherComputer();
      h.bridge.stealthVersion = null;
      h.store.preference = 'wireguard';
      try {
        final app = await launch(tester, h);
        await app.quickConnect();
        await tester.pumpAndSettle();
        expect(find.text('Abonnement requis'), findsOneWidget);
        app.selectSection(AppSection.devices);
        await tester.pumpAndSettle();
        expect(
          await app.revokeDevice(app.devices.single),
          DeviceRevocationResult.revoked,
        );
        app.selectSection(AppSection.connection);
        await tester.pumpAndSettle();
        expect(find.text('Abonnement requis'), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(const ValueKey('connection-primary-action')),
            matching: find.text('Mon compte'),
          ),
          findsOneWidget,
        );
        expect(h.server.subscriptionReads, 1);
        h.server.subscribed = true;
        await app.refreshSubscription();
        await tester.pumpAndSettle();
        expect(find.text('Abonnement requis'), findsNothing);
        expect(app.deviceEnrollmentIssue, isNull);
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        h.close();
      }
    });

    test(
      'a place freed during the refusal refresh is immediately usable',
      () async {
        final h = DeviceLab();
        addTearDown(h.close);
        h.server
          ..limit = 1
          ..addOtherComputer();
        final app = h.open();
        await app.initialize();
        await pumpEventQueue();
        h.server.beforeRequest['register source'] = () {
          h.server.beforeRequest['devices'] = () =>
              h.server.removeDevice(h.server.accounts.single.id);
        };
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.devices, isEmpty);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(app.canRetryWhileBlocked, isTrue);
        await app.retryConnection();
        expect(app.vpnStatus, VpnStatus.connected);
      },
    );

    for (final offline in [false, true]) {
      test('background enrollment after a manual refresh updates Devices '
          'once (list unavailable: $offline)', () async {
        final h = DeviceLab();
        addTearDown(h.close);
        h.server
          ..limit = 1
          ..addOtherComputer();
        final app = h.open();
        await app.initialize();
        await pumpEventQueue();
        app.selectSection(AppSection.devices);
        h.server.removeDevice(app.devices.single.deviceId);
        if (offline) {
          h.server.beforeAnswer['register source'] = () {
            h.server.beforeRequest['devices'] = () =>
                throw const HttpException('Unavailable');
          };
        }
        await app.refreshDevices();
        await pumpEventQueue(times: 200);
        expect(app.currentDeviceId, h.computers.single.id);
        expect(h.server.deviceReads, 3);
        expect(app.devicesReachable, !offline);
        expect(app.isLoadingDevices, isFalse);
        if (offline) await app.refreshDevices();
        expect(app.devices.where(app.isCurrentDevice), hasLength(1));
        expect(app.deviceLimit - app.devices.length, 0);
        expect(h.bridge.attempts, isEmpty);
      });
    }
  });
}
