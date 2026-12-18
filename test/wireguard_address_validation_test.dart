// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/wireguard_bridge.dart';

Map<String, dynamic> configurationJson(List<Object?> dns) => {
  'device_id': 'validation-fixture',
  'address': '10.20.0.2/32',
  'dns': dns,
  'server_public_key': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
  'endpoint': '192.0.2.1:51820',
  'allowed_ips': ['0.0.0.0/0'],
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.fuzevpn/windows_wireguard');
  var nativeCalls = 0;
  MethodCall? lastCall;

  setUp(() {
    nativeCalls = 0;
    lastCall = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          nativeCalls++;
          lastCall = call;
          return null;
        });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  // Match TestAllowedIpsFullTunnel in wireguard_local_identity_test.cpp.
  for (final dualStack in [false, true]) {
    test(
      'canonical address families on the channel, dual=$dualStack',
      () async {
        final json = {
          ...configurationJson(['10.66.0.1']),
          'address': '10.66.0.2/32',
          'allowed_ips': ['0.0.0.0/0', '::/0'],
          if (dualStack) ...{
            'addresses': ['10.66.0.2/32', 'fd00:66::2/128'],
            'ip_families': ['ipv4', 'ipv6'],
          },
        };
        final config = DeviceConfiguration.fromJson(json);
        expect(config.supportsIpv6, dualStack);
        await WireGuardBridge().connect(config);
        expect(lastCall!.method, 'connect');
        final arguments = lastCall!.arguments as Map<Object?, Object?>;
        expect(arguments['addresses'], [
          '10.66.0.2/32',
          if (dualStack) 'fd00:66::2/128',
        ]);
        expect(arguments['allowedIps'], ['0.0.0.0/0', if (dualStack) '::/0']);
      },
    );
  }

  test('explicit or signed conflicting families cannot be rewritten', () {
    final json = {
      ...configurationJson(['10.66.0.1']),
      'allowed_ips': ['0.0.0.0/0', '::/0'],
    };
    for (final extra in [
      {
        'addresses': [json['address']],
        'ip_families': ['ipv4'],
      },
      {
        'server_authorization_key_id': 'example',
        'server_authorization_expires': '1800000000',
        'server_authorization_signature': 'example',
      },
    ]) {
      expect(
        () => DeviceConfiguration.fromJson({...json, ...extra}),
        throwsFormatException,
      );
    }
  });

  for (final dns in [
    ['1.1.1.1'],
    ['2001:db8::53'],
    ['192.0.2.53', 'FD00:ABCD::53', '::ffff:192.0.2.53'],
    List.filled(8, '1.1.1.1'),
  ]) {
    test('numeric DNS servers are preserved: $dns', () async {
      final configuration = DeviceConfiguration.fromJson(
        configurationJson(dns),
      );
      expect(configuration.dns, dns);
      await WireGuardBridge().connect(configuration);
      expect(nativeCalls, 1);
    });
  }

  for (final dns in <List<Object?>>[
    [],
    [null],
    [53],
    ['face'],
    ['deadbeef'],
    ['dns.example'],
    ['999.999.999.999'],
    ['1.1.1'],
    ['1.1.1.1/32'],
    ['1.1.1.1:53'],
    ['[2001:db8::53]'],
    ['fd00::1:'],
    ['fe80::1%2'],
    [' 1.1.1.1'],
    ['1.1.1.1 '],
    ['1.1.1.1\u0000suffix'],
    ['1.1.1.1\nPostUp = bad'],
    ['1.1.1.1', 'face'],
    List.filled(9, '1.1.1.1'),
  ]) {
    test('invalid DNS cannot reach the native channel: $dns', () async {
      await expectLater(
        () async => WireGuardBridge().connect(
          DeviceConfiguration.fromJson(configurationJson(dns)),
        ),
        throwsFormatException,
      );
      expect(nativeCalls, 0);
    });
  }

  test('malformed ULA cannot reach the native channel', () async {
    final json = configurationJson(['1.1.1.1'])
      ..['addresses'] = ['10.20.0.2/32', 'fd00::1:/128']
      ..['ip_families'] = ['ipv4', 'ipv6']
      ..['allowed_ips'] = ['0.0.0.0/0', '::/0'];
    await expectLater(
      () async => WireGuardBridge().connect(DeviceConfiguration.fromJson(json)),
      throwsFormatException,
    );
    expect(nativeCalls, 0);
  });

}
