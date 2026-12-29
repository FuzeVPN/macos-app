// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/desktop_platforms.dart';

class _DelayedStore extends SecureStore {
  final writes = <Completer<void>>[];

  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings value) {
    final write = Completer<void>();
    writes.add(write);
    return write.future;
  }
}

class _Controller extends AppController {
  _Controller(_DelayedStore store) : super(store: store) {
    isInitialized = true;
    isLoadingLocations = false;
    language = AppLanguage.french;
    section = AppSection.settings;
    profile = const UserProfile(
      userId: 'test',
      email: 'test@example.invalid',
      firstName: 'Test',
      emailVerified: true,
    );
    splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true);
  }

  @override
  Future<void> initialize() async {}
}

final _field = find.byKey(const ValueKey('split-tunnel-range-field'));
final _add = find.byKey(const ValueKey('split-tunnel-add'));

Future<void> _open(WidgetTester tester, _Controller controller) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1280, 720);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(controller.dispose);
  await tester.pumpWidget(FuzeVpnApp(controller: controller));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const ValueKey('settings-category-privacy')));
  await tester.pumpAndSettle();
  await tester.ensureVisible(_field);
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('U07 keeps a rejected draft focused and clears on retry only', (
    tester,
  ) async {
    final store = _DelayedStore();
    final app = _Controller(store);
    await _open(tester, app);
    TextField field() => tester.widget<TextField>(_field);
    const input = 'https://WWW.Example.com/test';
    await tester.enterText(_field, input);
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();
    expect(store.writes, hasLength(1));
    expect(field().controller!.text, input);
    expect(field().enabled, isFalse);
    expect(tester.widget<FilledButton>(_add).onPressed, isNull);
    expect(
      find.textContaining('Déconnectez le VPN pour modifier'),
      findsNothing,
    );
    expect(app.splitTunnel.domains, isEmpty);

    store.writes.single.completeError(StateError('unavailable'));
    await tester.pumpAndSettle();
    expect(app.splitTunnel.domains, isEmpty);
    expect(field().controller!.text, input);
    expect(field().enabled, isTrue);
    expect(field().focusNode!.hasPrimaryFocus, isTrue);
    expect(
      find.text('Le tunnel fractionné n’a pas pu être enregistré.'),
      findsOneWidget,
    );

    await tester.ensureVisible(_add);
    await tester.tap(_add);
    await tester.pumpAndSettle();
    expect(store.writes, hasLength(2));
    expect(field().controller!.text, input);
    expect(app.splitTunnelSettingsError, isNull);
    store.writes.last.complete();
    await tester.pumpAndSettle();
    expect(field().controller!.text, isEmpty);
    expect(field().enabled, isTrue);
    expect(app.splitTunnel.domains.single.name, 'www.example.com');
    expect(tester.takeException(), isNull);
  });

  testWidgets('U07 ignores an unfinished save after closing the panel', (
    tester,
  ) async {
    final store = _DelayedStore();
    final app = _Controller(store);
    await _open(tester, app);
    await tester.enterText(_field, '192.168.1.0/24');
    await tester.tap(_add);
    await tester.pumpAndSettle();
    expect(store.writes, hasLength(1));
    await tester.pumpWidget(const SizedBox.shrink());
    store.writes.single.completeError(StateError('unavailable'));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });

  for (final host in HostPlatform.values) {
    for (final saved in [true, false]) {
      testWidgets('U07 a VPN restart during a save '
          '(${host.name}, saved: $saved)', (tester) async {
        withHostPlatform(host);
        final store = _DelayedStore();
        final app = _Controller(store);
        await _open(tester, app);
        const draft = '192.168.1.5/24';
        await tester.enterText(_field, draft);
        await tester.tap(_add);
        await tester.pumpAndSettle();
        app
          ..vpnStatus = VpnStatus.connected
          ..notifyListeners();
        if (saved) {
          store.writes.single.complete();
        } else {
          store.writes.single.completeError(StateError('unavailable'));
        }
        await tester.pumpAndSettle();
        final committed = saved && host == HostPlatform.macos;
        if (committed) {
          expect(app.splitTunnel.ranges.single.cidr, '192.168.1.0/24');
        } else {
          expect(app.splitTunnel.ranges, isEmpty);
        }
        expect(_field, findsNothing);
        expect(
          find.text('Déconnectez le VPN pour modifier le tunnel fractionné.'),
          findsOneWidget,
        );
        final summary = find.byKey(const ValueKey('settings-active-routing'));
        expect(summary, host == HostPlatform.macos ? findsOne : findsNothing);
        if (host == HostPlatform.macos) {
          expect(find.text('Portée de la protection inconnue'), findsOne);
          expect(find.text('Réglages de la prochaine connexion'), findsOne);
        }
        app
          ..vpnStatus = VpnStatus.disconnected
          ..notifyListeners();
        await tester.pumpAndSettle();
        expect(summary, findsNothing);
        expect(
          tester.widget<TextField>(_field).controller!.text,
          committed ? '' : draft,
        );
      });
    }
  }
}
