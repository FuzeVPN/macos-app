// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/controller/app_preferences.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

// Keep the synthetic account and tunnel. Exercise the real record formats,
// migrations and missing-key behavior on a simulated keychain.
class _Store extends fixtures.ProbeStore {
  final _channel = SecureStore();
  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<SecuritySettings> securitySettings() => _channel.securitySettings();
  @override
  Future<void> saveSelectedLocation(String value) =>
      _channel.saveSelectedLocation(value);
  @override
  Future<List<String>> favoriteLocationIds() => _channel.favoriteLocationIds();
  @override
  Future<List<String>> recentLocationIds() => _channel.recentLocationIds();
  @override
  Future<void> saveRecentLocationIds(Iterable<String> values) =>
      _channel.saveRecentLocationIds(values);
}

class _Window extends fixtures.ProbeWindow {
  bool approved = false;
  NotificationPermission permission = NotificationPermission.denied;

  @override
  Future<bool> isLaunchAtStartupEnabled() async => approved;
  @override
  Future<void> setLaunchAtStartup(bool enabled) async {
    if (!approved) throw PlatformException(code: 'startup_approval_required');
  }

  @override
  Future<NotificationPermission?> notificationPermission() async => permission;
  @override
  Future<NotificationPermission?> requestNotificationPermission() async =>
      permission;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.fuzevpn/secure_store');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const security = 'security_settings';
  const favorites = 'favorite_locations';
  const recents = 'recent_locations';
  const denied = 'storage_access_denied';
  late Map<String, String> disk;
  late Set<String> unreadable;
  late List<String> writes;
  Future<void> Function(String key)? beforeRead, beforeWrite;

  setUp(() {
    withHostPlatform(HostPlatform.macos);
    disk = {security: 'v3|1|1|1|0'};
    unreadable = {};
    writes = [];
    beforeRead = beforeWrite = null;
    messenger.setMockMethodCallHandler(channel, (call) async {
      final args = call.arguments as Map;
      final key = args['key'] as String;
      if (call.method == 'read') {
        await beforeRead?.call(key);
        if (unreadable.contains(key)) throw PlatformException(code: denied);
        return disk[key];
      }
      if (call.method == 'write') {
        writes.add(key);
        await beforeWrite?.call(key);
        disk[key] = args['value'] as String;
      }
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  });

  Future<AppController> launch() async {
    final app = fixtures.makeController(store: _Store());
    addTearDown(app.dispose);
    await app.initialize();
    return app;
  }

  testWidgets('a queued theme cannot erase a refused location choice or star', (
    tester,
  ) async {
    final app = fixtures.makeController(store: _Store());
    await app.initialize();
    app.section = AppSection.locations;
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    final gate = Completer<void>();
    beforeWrite = (key) async {
      if (key == 'selected_location') await gate.future;
      if (key == 'selected_location' || key == favorites) {
        throw PlatformException(code: denied);
      }
    };
    final choice = app.prepareLocationChange(fixtures.target);
    await tester.idle();
    final theme = app.setTheme(ThemeMode.dark);
    gate.complete();
    expect(await choice, LocationChangePreparation.saveFailed);
    await theme;
    expect(app.themeMode, ThemeMode.dark);
    expect(app.selectedLocation, fixtures.source);
    expect(app.locationSettingsError, contains('serveur choisi'));
    await app.toggleFavoriteLocation(fixtures.target);
    await tester.pumpAndSettle();
    expect(app.locationSettingsErrors, hasLength(2));
    expect(app.settingsPageError, isNull);
    for (final message in app.locationSettingsErrors) {
      expect(find.text(message), findsOneWidget);
    }
    beforeWrite = null;
    await app.prepareLocationChange(fixtures.target);
    expect(app.locationSettingsError, contains('favori'));
    await app.toggleFavoriteLocation(fixtures.target);
    expect(app.locationSettingsErrors, isEmpty);
    await tester.pumpWidget(const SizedBox());
    app.dispose();
  });

  test(
    'a server saved during a connected change clears an earlier refusal',
    () async {
      final app = await launch();
      beforeWrite = (key) async {
        if (key == 'selected_location') throw PlatformException(code: denied);
      };
      expect(
        await app.prepareLocationChange(fixtures.target),
        LocationChangePreparation.saveFailed,
      );
      beforeWrite = null;
      await app.toggleConnection();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.locationSettingsError, isNotEmpty);
      await app.confirmLocationChange(fixtures.target);
      expect(app.selectedLocation?.id, fixtures.target.id);
      expect(app.locationSettingsError, isNull);
    },
  );

  for (final ipv4First in [true, false]) {
    testWidgets(
      'IPv4 and security warnings recover separately (IPv4 first: $ipv4First)',
      (tester) async {
        unreadable.add(security);
        final app = fixtures.makeController(store: _Store());
        await app.initialize();
        app.section = AppSection.settings;
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('settings-category-privacy')),
        );
        await tester.pumpAndSettle();
        beforeWrite = (key) async {
          if (key == 'ipv4_only') throw PlatformException(code: denied);
        };
        await app.setIpv4Only(true);
        await tester.pumpAndSettle();
        final group = find.text(app.securityGroupError!);
        final ipv4 = find.text(app.ipv4OnlySettingsError!);
        expect(group, findsOneWidget);
        expect(ipv4, findsOneWidget);
        expect(app.ipv4OnlyEnabled, isFalse);
        expect(
          tester.getTopLeft(ipv4).dy,
          greaterThan(tester.getTopLeft(find.text('IPv4 uniquement')).dy),
        );
        unreadable.clear();
        beforeWrite = null;
        if (ipv4First) {
          await app.setIpv4Only(true);
        } else {
          await app.retrySecuritySettings();
        }
        await tester.pumpAndSettle();
        expect(group, ipv4First ? findsOneWidget : findsNothing);
        expect(ipv4, ipv4First ? findsNothing : findsOneWidget);
        if (ipv4First) {
          await app.retrySecuritySettings();
        } else {
          await app.setIpv4Only(true);
        }
        await tester.pumpAndSettle();
        expect(app.ipv4OnlyEnabled, isTrue);
        expect(group, findsNothing);
        expect(ipv4, findsNothing);
        await tester.pumpWidget(const SizedBox());
        app.dispose();
      },
    );
  }

  testWidgets(
    'each settings error survives unrelated saves and clears on its own retry',
    (tester) async {
      final app = fixtures.makeController(store: _Store());
      await app.initialize();
      final changes = <PreferenceField, Future<void> Function()>{
        PreferenceField.theme: () => app.setTheme(ThemeMode.dark),
        PreferenceField.protocol: () =>
            app.setProtocolPreference(VpnProtocolPreference.openVpn),
        PreferenceField.menuBar: () => app.setMenuBarIconVisible(false),
        PreferenceField.autoConnect: () => app.setAutoConnectOnLaunch(true),
        PreferenceField.notifications: () => app.setWindowsNotifications(false),
        PreferenceField.language: () async {
          await app.setLanguage(AppLanguage.english);
        },
      };
      beforeWrite = (_) async => throw PlatformException(code: denied);
      for (final change in changes.values) {
        await change();
      }
      beforeWrite = null;
      await app.prepareLocationChange(fixtures.target);
      app.section = AppSection.settings;
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      const connection = {
        PreferenceField.protocol,
        PreferenceField.autoConnect,
      };
      for (final field in changes.keys.where(
        (key) => !connection.contains(key),
      )) {
        expect(find.text(app.preferenceError(field)!), findsOneWidget);
      }
      await tester.tap(
        find.byKey(const ValueKey('settings-category-connection')),
      );
      await tester.pumpAndSettle();
      for (final field in connection) {
        expect(find.text(app.preferenceError(field)!), findsOneWidget);
      }
      final remaining = changes.keys.toSet();
      for (final entry in changes.entries) {
        for (final field in remaining) {
          expect(app.preferenceError(field), isNotEmpty, reason: field.name);
        }
        await entry.value();
        expect(app.preferenceError(entry.key), isNull);
        remaining.remove(entry.key);
      }
      expect(app.settingsPageError, isNull);
      await tester.pumpWidget(const SizedBox());
      app.dispose();
    },
  );

  test(
    'an older failure cannot undo the latest switch or its success',
    () async {
      final app = await launch();
      for (final (field, change) in [
        (PreferenceField.autoConnect, app.setAutoConnectOnLaunch),
        (PreferenceField.menuBar, app.setMenuBarIconVisible),
      ]) {
        final gate = Completer<void>();
        beforeWrite = (_) async {
          beforeWrite = null;
          await gate.future;
          throw PlatformException(code: denied);
        };
        final initial = field == PreferenceField.menuBar;
        final pending = change(!initial);
        await Future<void>.delayed(Duration.zero);
        final latest = change(initial);
        gate.complete();
        await Future.wait([pending, latest]);
        expect(app.preferenceError(field), isNull);
      }
      expect(app.autoConnectOnLaunch, isFalse);
      expect(app.menuBarIconVisible, isTrue);
    },
  );

  test('system approvals clear only their respective warnings', () async {
    final window = _Window();
    final app = fixtures.makeController(store: _Store(), window: window);
    addTearDown(app.dispose);
    await app.initialize();
    await app.setLaunchWithWindows(true);
    await app.setWindowsNotifications(true);
    beforeWrite = (_) async => throw PlatformException(code: denied);
    await app.setTheme(ThemeMode.dark);
    expect(
      app.preferenceError(PreferenceField.launch),
      AppPreferences.launchApprovalRequiredMessage,
    );
    expect(
      app.preferenceError(PreferenceField.notifications),
      AppPreferences.notificationsRefusedMessage,
    );
    window.approved = true;
    await app.refreshLaunchWithWindows();
    expect(app.preferenceError(PreferenceField.launch), isNull);
    expect(app.preferenceError(PreferenceField.notifications), isNotEmpty);
    window.permission = NotificationPermission.granted;
    await app.refreshNotificationPermission();
    expect(app.preferenceError(PreferenceField.notifications), isNull);
    expect(app.settingsPageError, contains('thème'));
    beforeWrite = null;
    await app.setTheme(ThemeMode.dark);
    expect(app.settingsPageError, isNull);
  });

  test(
    'IPv4 cannot mask a failed read and partial edits merge in order',
    () async {
      unreadable.add(security);
      final app = await launch();
      expect(app.automaticReconnectEnabled, isTrue);
      unreadable.clear();
      await app.setIpv4Only(true);
      expect(app.ipv4OnlyEnabled, isTrue);
      expect(writes, ['ipv4_only']);
      expect(app.securitySettingsError, isNotEmpty);
      await Future.wait([
        app.setKillSwitch(false),
        app.setDnsProtection(false),
      ]);
      expect(disk[security], 'v3|0|0|1|0');
      expect(app.securitySettingsError, isNull);
      expect(app.automaticReconnectEnabled, isFalse);
      final reopened = await launch();
      expect(reopened.killSwitchEnabled, isFalse);
      expect(reopened.dnsProtectionEnabled, isFalse);
      expect(reopened.automaticReconnectEnabled, isFalse);
    },
  );

  test(
    'denied access cannot be reset or overwritten by another switch',
    () async {
      unreadable.add(security);
      final app = await launch();
      await app.setKillSwitch(false);
      await app.retrySecuritySettings(discardCorrupt: true);
      expect(app.securityCanReset, isFalse);
      expect(app.securityNeedsReload, isTrue);
      expect(app.killSwitchEnabled, isTrue);
      unreadable.clear();
      await app.retrySecuritySettings();
      expect(app.automaticReconnectEnabled, isFalse);
      expect(app.securityNeedsReload, isFalse);
      expect(writes, isEmpty);
    },
  );

  test(
    'a restored session during a reread cancels the queued protection edit',
    () async {
      unreadable.add(security);
      final app = await launch();
      unreadable.clear();
      beforeRead = (key) async {
        if (key == security) app.vpnStatus = VpnStatus.connected;
      };
      await app.setKillSwitch(false);
      expect(app.killSwitchEnabled, isTrue);
      expect(app.securityNeedsReload, isTrue);
      expect(writes, isEmpty);
    },
  );

  test(
    'reset rechecks both corruption and permission before writing',
    () async {
      disk[security] = 'invalid';
      final app = await launch();
      expect(app.securityCanReset, isTrue);
      await app.setKillSwitch(false);
      unreadable.add(security);
      await app.retrySecuritySettings(discardCorrupt: true);
      expect(app.securityCanReset, isFalse);
      unreadable.clear();
      await app.retrySecuritySettings();
      expect(app.securityCanReset, isTrue);
      disk[security] = 'v3|1|1|1|0';
      await app.retrySecuritySettings(discardCorrupt: true);
      expect(writes, isEmpty);
      expect(app.securitySettingsError, isNull);
      expect(app.automaticReconnectEnabled, isFalse);
    },
  );

  test(
    'a refused write after recovery keeps the newly readable values',
    () async {
      disk[favorites] = fixtures.source.id;
      unreadable.addAll([security, favorites]);
      final app = await launch();
      unreadable.clear();
      beforeWrite = (key) async => throw PlatformException(code: denied);
      await app.setKillSwitch(false);
      await app.toggleFavoriteLocation(fixtures.target);
      expect(app.securityNeedsReload, isFalse);
      expect(app.automaticReconnectEnabled, isFalse);
      expect(app.killSwitchEnabled, isTrue);
      expect(app.favoriteLocationIds, {fixtures.source.id});
      expect(app.locationSettingsError, isNotEmpty);
      expect(app.securitySettingsError, isNotEmpty);
      expect(disk[security], 'v3|1|1|1|0');
      expect(disk[favorites], fixtures.source.id);
    },
  );

  testWidgets('only confirmed corruption can restore security defaults', (
    tester,
  ) async {
    disk[security] = 'invalid';
    final app = fixtures.makeController(store: _Store());
    await app.initialize();
    app.section = AppSection.settings;
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    Future<void> tap(String key) async {
      final target = find.byKey(ValueKey(key));
      await tester.ensureVisible(target);
      await tester.tap(target);
      await tester.pumpAndSettle();
    }

    await tap('settings-category-privacy');
    await tap('security-retry');
    await tap('security-reset');
    await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
    await tester.pumpAndSettle();
    expect(writes, isEmpty);
    await tap('security-reset');
    await tap('security-reset-confirm');
    expect(writes, [security]);
    expect(disk[security], 'v3|1|1|1|1');
    expect(app.securitySettingsError, isNull);
    await tester.pumpWidget(const SizedBox());
    app.dispose();
  });

  test(
    'legacy migration waits for every saved choice to be readable',
    () async {
      disk.remove(security);
      disk['automatic_reconnect'] = 'false';
      disk['dns_protection'] = 'false';
      unreadable.add('automatic_reconnect');
      final app = await launch();
      expect(app.securityCanReset, isFalse);
      expect(writes, isEmpty);
      unreadable.clear();
      await app.retrySecuritySettings();
      expect(disk[security], 'v3|1|0|1|0');
      expect(app.automaticReconnectEnabled, isFalse);
    },
  );

  test(
    'favorites are merged after a failed read, including unseen stars',
    () async {
      disk[favorites] = fixtures.source.id;
      unreadable.add(favorites);
      final app = await launch();
      await app.toggleFavoriteLocation(fixtures.target);
      expect(app.locationSettingsError, isNotEmpty);
      expect(writes, isEmpty);
      unreadable.clear();
      await Future.wait([
        app.toggleFavoriteLocation(fixtures.target),
        app.toggleFavoriteLocation(fixtures.source),
      ]);
      expect(app.locationSettingsError, isNull);
      expect(writes, [favorites]);
      expect((await launch()).favoriteLocationIds, {
        fixtures.source.id,
        fixtures.target.id,
      });
      await app.toggleFavoriteLocation(fixtures.source);
      expect(disk[favorites], fixtures.target.id);
    },
  );

  test(
    'unrelated successes cannot hide a refused favorite before the next frame',
    () async {
      final app = await launch();
      final gate = Completer<void>();
      beforeWrite = (key) async {
        if (key == favorites && !gate.isCompleted) {
          await gate.future;
          throw PlatformException(code: denied);
        }
      };
      final first = app.toggleFavoriteLocation(fixtures.source);
      await Future<void>.delayed(Duration.zero);
      final second = app.toggleFavoriteLocation(fixtures.target);
      gate.complete();
      await Future.wait([first, second]);
      expect(disk[favorites], fixtures.target.id);
      expect(app.locationSettingsError, contains('favori'));
      await app.setTheme(ThemeMode.dark);
      await app.setLanguage(AppLanguage.english);
      expect(app.themeMode, ThemeMode.dark);
      expect(app.language, AppLanguage.english);
      expect(app.locationSettingsError, contains('favori'));
      await app.toggleFavoriteLocation(fixtures.source);
      expect(app.locationSettingsError, isNull);
      expect(app.favoriteLocationIds, {fixtures.source.id, fixtures.target.id});
    },
  );

  test(
    'recent visits during an outage merge once, newest first, capped at five',
    () async {
      disk[recents] = 'a\nb\nc\nd\ne';
      unreadable.add(recents);
      final preferences = AppPreferences(
        store: _Store(),
        window: fixtures.ProbeWindow(),
        notify: () {},
        isDisposed: () => false,
      );
      await preferences.load();
      preferences.recordRecent('x');
      await Future<void>.delayed(Duration.zero);
      expect(writes, isEmpty);
      unreadable.clear();
      preferences.recordRecent('b');
      preferences.recordRecent('y');
      await Future<void>.delayed(Duration.zero);
      expect(preferences.recentLocationIds, ['y', 'b', 'x', 'a', 'c']);
      expect(disk[recents], 'y\nb\nx\na\nc');
      expect(writes, [recents]);
    },
  );
}
