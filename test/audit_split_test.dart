// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/controller/app_preferences.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/openvpn_bridge.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/wireguard_bridge.dart';

import 'support/desktop_platforms.dart';

const _configuration = DeviceConfiguration(
  deviceId: 'device-1',
  address: '10.10.0.2/32',
  dns: ['10.10.0.1'],
  serverPublicKey: 'synthetic',
  endpoint: '198.51.100.10:51820',
  allowedIps: ['0.0.0.0/0'],
);

final _activation = OpenVpnActivation(
  deviceId: 'device-1',
  protocol: 'openvpn',
  certificatePem: 'synthetic',
  caCertificatePem: 'synthetic',
  tlsCryptV2ClientKey: 'synthetic',
  endpoint: '198.51.100.10',
  dns: const ['10.10.0.1'],
  address: '10.10.0.2/32',
  serverName: 'server.example',
  remoteCertTlsServer: true,
  ciphers: const ['AES-256-GCM'],
  notAfter: DateTime.utc(2100),
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));
  for (final (input, host) in [
    (
      'shop.example.org/redirect?url=https://cdn.example.net/',
      'shop.example.org',
    ),
    ('cafe.de:443', 'cafe.de'),
    ('https://cafe.de:443/', 'cafe.de'),
    ('cafe.de:443/ab:cd', 'cafe.de'),
    ('//shop.example.org:443/#https://cdn.example.net/', 'shop.example.org'),
    ('SHOP.EXAMPLE.ORG?target=https://other.net', 'shop.example.org'),
    ('https://bücher.example/a?to=https://other.net', 'xn--bcher-kva.example'),
  ]) {
    test('audit split domain - $input', () async {
      final wireCalls = captureChannelCalls('com.fuzevpn/wireguard');
      final openCalls = captureChannelCalls('com.fuzevpn/openvpn');
      final wire = WireGuardBridge();
      final open = OpenVpnBridge();
      final preferences = AppPreferences(
        store: SecureStore(),
        window: const _Window(),
        notify: () {},
        isDisposed: () => false,
      );
      for (final mode in SplitTunnelMode.values) {
        final updated = SplitTunnelSettings.disabled
            .copyWith(enabled: true, mode: mode)
            .withAddedEntry(input, error: fail)!;
        expect(updated.domains.single.name, host);
        final restored = SplitTunnelSettings.tryParse(
          updated.toStorageValue(),
        )!;
        expect(restored.channelArguments['splitTunnelMode'], mode.name);
        expect(restored.channelArguments['splitTunnelDomains'], [host]);

        preferences.splitTunnel = restored;
        preferences.configureNative(wire, open);
        await wire.prepareNetworkProtection();
        await wire.connect(_configuration);
        await wire.prepareStealthConnection();
        await wire.connectStealth(
          _configuration,
          accountId: 'account-1',
          clientPublicKey: 'synthetic',
          attempt: const {'address': '203.0.113.1'},
        );
        await open.prepareNetworkProtection();
        await open.importAndConnect(_activation);
        expect(wireCalls.map((call) => call.method), [
          'prepareConnection',
          'connect',
          'prepareConnection',
          'connectStealth',
        ]);
        expect(openCalls.map((call) => call.method), [
          'prepareConnection',
          'importAndConnect',
        ]);
        for (final call in [...wireCalls, ...openCalls]) {
          final args = call.arguments as Map;
          expect(args['splitTunnelMode'], mode.name, reason: call.method);
          expect(args['splitTunnelDomains'], [host], reason: call.method);
        }
        wireCalls.clear();
        openCalls.clear();
      }
    });
  }

  test('refuses ambiguous authorities and keeps literal IPv6 ranges', () {
    const settings = SplitTunnelSettings.disabled;
    for (final text in [
      'https://a.example@b.example/',
      'cafe.de:65536',
      'cafe.de:bad',
      'https:///path?next=https://other.net',
    ]) {
      expect(
        settings.withAddedEntry(text, error: (_) {}),
        isNull,
        reason: text,
      );
    }
    final update = settings.withAddedEntry('2001:db8::1/64', error: fail)!;
    expect(update.ranges.single.cidr, '2001:db8::/64');
    expect(update.domains, isEmpty);
  });

  const record = {
    'v': 2,
    'enabled': true,
    'mode': 'include',
    'include': ['10.0.0.0/8'],
    'includeDomains': ['a.example.org'],
    'exclude': [],
    'excludeDomains': [],
    'lan': false,
  };
  final names = List.generate(17, (i) => 's$i.example.org');
  final ranges = List.generate(17, (i) => '10.0.$i.0/24');
  test('an unreadable or truncated inclusion is never reactivated', () {
    for (final change in [
      {
        'includeDomains': ['a.example.org', 'B.example.org'],
      },
      {
        'includeDomains': ['a.example.org', 'nas.local'],
      },
      {'includeDomains': names},
      {
        'includeDomains': ['a.example.org', null],
      },
      {
        'include': ['10.0.0.0/8', 42],
      },
      {
        'include': ['10.0.0.0/8', '127.0.0.1'],
      },
      {'include': ranges},
      {'include': '10.0.0.0/8'},
      {'v': 1},
    ]) {
      for (final enabled in [true, false]) {
        final value = jsonEncode({...record, ...change, 'enabled': enabled});
        expect(SplitTunnelSettings.tryParse(value), isNull, reason: value);
      }
    }
  });

  test('duplicate entries and covered domains do not lose coverage', () {
    final value = jsonEncode({
      ...record,
      'includeDomains': [...names.take(16), names.first, 'example.org'],
      'include': [...ranges.take(16), ranges.first],
    });
    final settings = SplitTunnelSettings.tryParse(value)!;
    expect(settings.channelArguments['splitTunnelDomains'], ['example.org']);
    expect(
      settings.channelArguments['splitTunnelRoutes'],
      ranges.take(16).toList(),
    );
  });

  test('invalid exclusions can still fall back to the full tunnel', () {
    final value = jsonEncode({
      ...record,
      'mode': 'exclude',
      'excludeDomains': ['A.example.org', ...names],
      'exclude': [null, ...ranges],
    });
    final settings = SplitTunnelSettings.tryParse(value)!;
    expect(settings.effectiveMode, 'exclude');
    expect(
      settings.channelArguments['splitTunnelDomains'],
      names.take(16).toList(),
    );
    expect(
      settings.channelArguments['splitTunnelRoutes'],
      ranges.take(16).toList(),
    );
  });

  test('partial inclusion loads as full tunnel with a visible error', () async {
    const channel = MethodChannel('com.fuzevpn/secure_store');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final mutations = <String>[];
    final stored = jsonEncode({
      ...record,
      'includeDomains': ['a.example.org', 'B.example.org'],
    });
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method != 'read') mutations.add(call.method);
      return switch ((call.arguments as Map)['key']) {
        'security_settings' => SecuritySettings.secureDefaults.toStorageValue(),
        'split_tunnel_settings' => stored,
        _ => null,
      };
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final store = SecureStore();
    await expectLater(store.splitTunnelSettings(), throwsFormatException);
    final preferences = AppPreferences(
      store: store,
      window: const _Window(),
      notify: () {},
      isDisposed: () => false,
    );
    await preferences.load();
    expect(preferences.splitTunnel.effectiveMode, 'off');
    expect(preferences.splitTunnel.channelArguments, isEmpty);
    expect(preferences.splitTunnelSettingsError, isNotEmpty);
    expect(mutations, isEmpty);
  });
}

class _Window extends WindowBridge {
  const _Window();

  @override
  Future<bool> isLaunchAtStartupEnabled() async => false;
}
