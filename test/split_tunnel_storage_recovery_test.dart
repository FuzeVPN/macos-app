// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Store extends fixtures.ProbeStore {
  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<SplitTunnelSettings> splitTunnelSettings() =>
      SecureStore().splitTunnelSettings();
  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings value) =>
      SecureStore().saveSplitTunnelSettings(value);
}

class _WireGuard extends fixtures.ProbeWireGuard {
  SplitTunnelSettings? configured;
  @override
  void configureSplitTunnel(SplitTunnelSettings settings) {
    configured = settings;
    super.configureSplitTunnel(settings);
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.fuzevpn/secure_store');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final original = SplitTunnelSettings.disabled.copyWith(
    enabled: true,
    mode: SplitTunnelMode.include,
    includedRanges: [SplitTunnelRange.tryParse('192.0.2.0/24')!],
    excludedDomains: [SplitTunnelDomain.tryParse('www.example.org')!],
  );
  late String record;
  late String? failure;
  late List<String> mutations;
  setUp(() {
    withHostPlatform(HostPlatform.macos);
    record = original.toStorageValue();
    failure = null;
    mutations = [];
    messenger.setMockMethodCallHandler(channel, (call) async {
      final args = call.arguments as Map;
      if (args['key'] != 'split_tunnel_settings') return null;
      if (call.method == 'read') {
        if (failure case final code?) throw PlatformException(code: code);
        return record;
      }
      mutations.add(call.method);
      if (call.method == 'write') record = args['value'] as String;
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  });

  for (final code in [
    'storage_access_denied',
    'storage_io_error',
    'storage_decryption_failed',
    'storage_corrupt',
  ]) {
    test(
      'a failed read preserves both lists through recovery ($code)',
      () async {
        failure = code;
        final wg = _WireGuard();
        final app = fixtures.makeController(store: _Store(), wg: wg);
        addTearDown(app.dispose);
        await app.initialize();
        expect(app.splitTunnelSettingsError, isNotEmpty);
        expect(app.splitTunnelCanReset, code == 'storage_corrupt');
        expect(wg.configured!.channelArguments, isEmpty);
        await app.retrySplitTunnelSettings();
        expect(app.splitTunnelNeedsReload, isTrue);
        failure = null;
        await app.setSplitTunnel(app.splitTunnel.copyWith(enabled: true));
        expect(mutations, isEmpty);
        final retry = app.retrySplitTunnelSettings(discardCorrupt: true);
        expect(app.canChangeNetworkProtection, isFalse);
        await retry;
        expect(app.splitTunnelSettingsError, isNull);
        expect(app.splitTunnelNeedsReload, isFalse);
        expect(app.splitTunnel.toStorageValue(), original.toStorageValue());
        expect(wg.configured!.channelArguments, original.channelArguments);
        expect(mutations, isEmpty);
      },
    );
  }

  test(
    'a fresh window recovers the original rules after access returns',
    () async {
      failure = 'storage_access_denied';
      final first = fixtures.makeController(store: _Store());
      await first.initialize();
      expect(first.splitTunnelNeedsReload, isTrue);
      first.dispose();
      failure = null;
      final reopened = fixtures.makeController(store: _Store());
      addTearDown(reopened.dispose);
      await reopened.initialize();
      expect(reopened.splitTunnel.toStorageValue(), original.toStorageValue());
      expect(reopened.splitTunnelSettingsError, isNull);
      expect(mutations, isEmpty);
    },
  );

  test(
    'an unreadable keychain prevents a pending reset of invalid JSON',
    () async {
      record = '{';
      final app = fixtures.makeController(store: _Store());
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.splitTunnelCanReset, isTrue);
      failure = 'storage_access_denied';
      await app.retrySplitTunnelSettings(discardCorrupt: true);
      expect(app.splitTunnelCanReset, isFalse);
      expect(app.splitTunnelNeedsReload, isTrue);
      expect(mutations, isEmpty);
    },
  );

  testWidgets('corruption requires confirmation before resetting the list', (
    tester,
  ) async {
    failure = 'storage_corrupt';
    final app = fixtures.makeController(store: _Store());
    await app.initialize();
    app.section = AppSection.settings;
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    final toggle = find.byKey(const ValueKey('split-tunnel-enabled'));
    Future<void> tap(String key) async {
      final target = find.byKey(ValueKey(key));
      await tester.ensureVisible(target);
      await tester.tap(target);
      await tester.pumpAndSettle();
    }

    await tap('settings-category-privacy');
    expect(find.text(app.splitTunnelSettingsError!), findsOneWidget);
    expect(tester.widget<SwitchListTile>(toggle).onChanged, isNull);
    await tap('split-tunnel-retry');
    await tap('split-tunnel-reset');
    await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
    await tester.pumpAndSettle();
    expect(mutations, isEmpty);
    await tap('split-tunnel-reset');
    await tap('split-tunnel-reset-confirm');
    expect(mutations, ['write']);
    expect(record, SplitTunnelSettings.disabled.toStorageValue());
    expect(app.splitTunnelSettingsError, isNull);
    expect(tester.widget<SwitchListTile>(toggle).onChanged, isNotNull);
    await tester.pumpWidget(const SizedBox());
    app.dispose();
  });
}
