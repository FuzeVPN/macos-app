// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/amneziawg_models.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/stealth_cache.dart';
import 'package:fuzevpn_macos/core/stealth_models.dart';

import 'amneziawg_api_test.dart' show amneziaWgProfileJson;

const _uuid = '1618ff34-66ae-497b-9dcf-047a95a55f0f';
final _grant = StealthGrant.fromJson({
  'device_id': 'dev_fixture',
  'wireguard': {'persistent_keepalive': 25},
  'entries': [
    {
      'entry_id': 'ent_fixture',
      'address': '203.0.113.24',
      'address_ipv6': '2001:db8::24',
      'port': 443,
      'transports': [
        {
          'type': 'vless-reality-xhttp',
          'uuid': _uuid,
          'server_name': 'example.test',
          'public_key': base64UrlEncode(List.filled(32, 12))
              .replaceAll('=', ''),
          'short_id': 'ab12',
          'fingerprint': 'chrome',
          'path': '/test',
          'mode': 'auto',
        },
      ],
    },
  ],
  'policy': {'max_parallel_connections': 3, 'order': 'as_listed'},
  'refresh_after': '2030-12-05T10:00:00Z',
  'valid_until': '2030-12-16T10:00:00Z',
});

StealthCache _record({StealthGrant? grant}) => StealthCache(
  accountId: 'usr_example',
  publicKey: base64Encode(List.filled(32, 23)),
  location: const Location(
    id: 'frankfurt-01',
    city: 'Frankfurt',
    displayName: 'Frankfurt 1',
    countryCode: 'DE',
    supportedIpFamilies: {IpFamily.ipv4, IpFamily.ipv6},
    supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.amneziaWg},
    amneziaWgDualStack: true,
    p2pAllowed: true,
  ),
  configuration: DeviceConfiguration(
    deviceId: 'dev_fixture',
    address: '10.0.0.2/32',
    addresses: const ['10.0.0.2/32', 'fd00::2/128'],
    ipFamilies: dualStackIpFamilies,
    dns: const ['10.0.0.1', 'fd00::1'],
    serverPublicKey: base64Encode(List.filled(32, 11)),
    endpoint: '[2001:db8::1]:51820',
    allowedIps: const ['0.0.0.0/0', '::/0'],
    serverAuthorization: const ServerAuthorization(
      keyId: 'test',
      signature: 'abc=',
      expires: '1924864200',
    ),
  ),
  grant: grant,
  suppressEarlyRefresh: grant != null,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.fuzevpn/windows_secure_store');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final store = SecureStore();
  String? stored;
  setUp(() {
    stored = null;
    messenger.setMockMethodCallHandler(channel, (call) async {
      final args = call.arguments as Map;
      expect(args['key'], 'stealth_cache');
      switch (call.method) {
        case 'read':
          return stored;
        case 'write':
          stored = args['value'] as String;
        case 'delete':
          stored = null;
        default:
          fail('Unexpected method');
      }
      return null;
    });
  });
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  final amneziaKey = base64Encode(List.filled(32, 99));
  Map<String, dynamic> profileJson({bool dualStack = false}) => {
    ...amneziaWgProfileJson(dualStack: dualStack),
    'device_id': 'dev_fixture',
    'location_id': 'frankfurt-01',
  };

  test('adding and removing AmneziaWG preserves the existing record', () async {
    final old = _record(grant: _grant);
    expect(old.toJson().containsKey('amneziawg'), isFalse);
    for (final dualStack in [false, true]) {
      final json = profileJson(dualStack: dualStack);
      final config = AmneziaWgProfile.fromJson(json).configuration!;
      final updated = old.withAmnezia(config, amneziaKey);
      await store.saveStealthCache(updated);
      final restored = (await store.stealthCache())!;
      expect(restored.amneziaWg!.toProfileJson(), json);
      expect(restored.amneziaPublicKey, amneziaKey);
      expect(restored.amneziaWg!.channelArguments, config.channelArguments);
      expect(restored.withAmnezia(null, null).toJson(), old.toJson());
    }
  });

  test('cached AmneziaWG requires a matching, ready profile and key', () async {
    final old = _record();
    final json = profileJson();
    final config = AmneziaWgProfile.fromJson(json).configuration!;
    final complete = old.withAmnezia(config, amneziaKey).toJson();
    expect(() => old.withAmnezia(config, null), throwsFormatException);
    expect(() => old.withAmnezia(null, amneziaKey), throwsFormatException);
    for (final wrong in [
      {...json, 'device_id': 'dev_other'},
      {...json, 'location_id': 'frankfurt-02'},
    ]) {
      final wrongConfig = AmneziaWgProfile.fromJson(wrong).configuration!;
      expect(
        () => old.withAmnezia(wrongConfig, amneziaKey),
        throwsFormatException,
      );
      stored = jsonEncode({...complete, 'amneziawg': wrong});
      await expectLater(store.stealthCache(), throwsFormatException);
    }
    for (final broken in [
      {'amnezia_public_key': null},
      {'amnezia_public_key': 'bad'},
      {'amneziawg': null},
      {
        'amneziawg': {...json, 'state': 'activating'},
      },
      {
        'amneziawg': {...json, 'parameters': {}},
      },
      {
        'amneziawg': {...json, 'endpoint': '192.0.2.10:51820'},
      },
    ]) {
      stored = jsonEncode({...complete, ...broken});
      await expectLater(store.stealthCache(), throwsFormatException);
    }
  });

  test(
    'the protected record pairs the complete grant and activation',
    () async {
      expect(await store.stealthCache(), isNull);
      final activation = _record();
      await store.saveStealthCache(activation);
      expect((await store.stealthCache())!.toJson(), activation.toJson());
      final granted = _record(grant: _grant);
      await store.saveStealthCache(granted);
      expect(stored, isNot(contains('private_key')));
      final restored = (await store.stealthCache())!;
      expect(restored.toJson(), granted.toJson());
      expect(restored.grant!.attempts, _grant.attempts);
      expect(restored.toString(), isNot(contains(_uuid)));
      await store.clearStealthCache();
      expect(await store.stealthCache(), isNull);
    },
  );

  test(
    'rejects a relay grant for a different device on write and read',
    () async {
      final different = StealthGrant.fromJson({
        ..._grant.toJson(),
        'device_id': 'dev_other',
      });
      expect(() => _record(grant: different).toJson(), throwsFormatException);
      stored = jsonEncode({..._record().toJson(), 'grant': different.toJson()});
      await expectLater(store.stealthCache(), throwsFormatException);
    },
  );

  test('malformed protected data is never reflected in errors', () async {
    final json = _record(grant: _grant).toJson();
    final config = json['configuration'] as Map;
    for (final broken in [
      '{"secret":"$_uuid",',
      jsonEncode({...json, 'version': 2}),
      jsonEncode({...json, 'account_id': ''}),
      jsonEncode({...json, 'public_key': _uuid}),
      for (final fields in [
        {'endpoint': 'host:0'},
        {'endpoint': '::1:51820'},
        {'server_public_key': ''},
        {
          'dns': [1],
        },
        {
          'allowed_ips': ['0.0.0.0/1'],
        },
        {'server_authorization_key_id': ''},
      ])
        jsonEncode({
          ...json,
          'configuration': {...config, ...fields},
        }),
    ]) {
      stored = broken;
      await expectLater(
        store.stealthCache(),
        throwsA(
          isA<FormatException>()
              .having((e) => e.source, 'source', isNull)
              .having((e) => e.message, 'message', isNot(contains(_uuid))),
        ),
      );
      expect(stored, broken);
    }
  });
}
