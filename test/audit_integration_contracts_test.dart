// SPDX-License-Identifier: MPL-2.0
// Audit 1.3.1, cross-group contracts between the interface and the native
// service: M4 server authorization forwarding, M9 unrouted split-tunnel
// ranges in a connect reply, L-Cancel routing and the tunnel_active refusal
// in support reports. Synthetic values only; no network or Windows changes.
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/diagnostics_support.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/openvpn_bridge.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/wireguard_bridge.dart';

Map<String, dynamic> _wireGuard([Map<String, dynamic> extra = const {}]) => {
  'device_id': 'device-123',
  'address': '10.10.0.2/24',
  'dns': ['10.10.0.1'],
  'server_public_key': 'public-key',
  'endpoint': '198.51.100.10:51820',
  'allowed_ips': ['0.0.0.0/0'],
  ...extra,
};

const _attestation = {
  'server_authorization_key_id': 'api-2026-12',
  'server_authorization_expires': 1796083200,
  'server_authorization_signature': 'c2lnbmF0dXJl',
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const wireGuardChannel = MethodChannel('com.fuzevpn/windows_wireguard');
  const openVpnChannel = MethodChannel('com.fuzevpn/windows_openvpn');
  tearDown(() {
    messenger.setMockMethodCallHandler(wireGuardChannel, null);
    messenger.setMockMethodCallHandler(openVpnChannel, null);
  });

  group('M4 server authorization', () {
    test('a well-formed attestation is parsed; Unix seconds become text', () {
      final parsed = DeviceConfiguration.fromJson(_wireGuard(_attestation))
          .serverAuthorization;
      expect(parsed, isNotNull);
      expect(parsed!.channelArguments, {
        'serverAuthorizationKeyId': 'api-2026-12',
        'serverAuthorizationExpires': '1796083200',
        'serverAuthorizationSignature': 'c2lnbmF0dXJl',
      });
    });

    test('a missing or malformed attestation is never forwarded', () {
      expect(
        DeviceConfiguration.fromJson(_wireGuard()).serverAuthorization,
        isNull,
      );
      for (final broken in <Map<String, dynamic>>[
        {..._attestation, 'server_authorization_key_id': 'a,b'},
        {..._attestation, 'server_authorization_key_id': 'k' * 65},
        {..._attestation, 'server_authorization_expires': '-1'},
        {..._attestation, 'server_authorization_expires': '1' * 21},
        {..._attestation, 'server_authorization_signature': 's' * 129},
        {..._attestation, 'server_authorization_signature': 'not base64!'},
        {..._attestation}..remove('server_authorization_signature'),
      ]) {
        expect(
          DeviceConfiguration.fromJson(_wireGuard(broken)).serverAuthorization,
          isNull,
          reason: broken.toString(),
        );
      }
    });

    test('WireGuard connect forwards the attestation unchanged', () async {
      Map<Object?, Object?>? arguments;
      messenger.setMockMethodCallHandler(wireGuardChannel, (call) async {
        expect(call.method, 'connect');
        arguments = call.arguments as Map<Object?, Object?>;
        return null;
      });
      final bridge = WireGuardBridge();
      await bridge.connect(
        DeviceConfiguration.fromJson(_wireGuard(_attestation)),
      );
      expect(arguments!['serverAuthorizationKeyId'], 'api-2026-12');
      expect(arguments!['serverAuthorizationExpires'], '1796083200');
      expect(arguments!['serverAuthorizationSignature'], 'c2lnbmF0dXJl');
      expect(bridge.unroutedSplitTunnelRanges, isEmpty);

      await bridge.connect(DeviceConfiguration.fromJson(_wireGuard()));
      expect(arguments!.containsKey('serverAuthorizationKeyId'), isFalse);
    });
  });

  group('M9 unrouted split-tunnel ranges', () {
    test('only the stable code with a list of ranges is read', () {
      expect(unroutedSplitTunnelRangesFromReply(null), isEmpty);
      expect(unroutedSplitTunnelRangesFromReply(true), isEmpty);
      expect(
        unroutedSplitTunnelRangesFromReply({
          'code': 'other',
          'splitTunnelUnroutedRanges': ['2001:db8::/32'],
        }),
        isEmpty,
      );
      expect(
        unroutedSplitTunnelRangesFromReply({
          'code': splitTunnelRangesUnroutedCode,
          'splitTunnelUnroutedRanges': ['2001:db8::/32', 7],
        }),
        ['2001:db8::/32'],
      );
    });

    test('both engines keep the ranges of their last connect reply', () async {
      messenger.setMockMethodCallHandler(
        wireGuardChannel,
        (call) async => {
          'code': 'split_tunnel_ranges_unrouted',
          'splitTunnelUnroutedRanges': ['2001:db8::/32'],
        },
      );
      final wireGuard = WireGuardBridge();
      await wireGuard.connect(DeviceConfiguration.fromJson(_wireGuard()));
      expect(wireGuard.unroutedSplitTunnelRanges, ['2001:db8::/32']);
      messenger.setMockMethodCallHandler(
        wireGuardChannel,
        (call) async => null,
      );
      await wireGuard.connect(DeviceConfiguration.fromJson(_wireGuard()));
      expect(wireGuard.unroutedSplitTunnelRanges, isEmpty);

      messenger.setMockMethodCallHandler(openVpnChannel, (call) async {
        expect(call.method, 'importAndConnect');
        return {
          'code': 'split_tunnel_ranges_unrouted',
          'splitTunnelUnroutedRanges': ['fd00::/8'],
        };
      });
      final openVpn = OpenVpnBridge();
      await openVpn.importAndConnect(
        OpenVpnActivation(
          deviceId: 'device-123',
          protocol: 'openvpn',
          certificatePem: 'certificate',
          caCertificatePem: 'ca',
          tlsCryptV2ClientKey: 'key',
          endpoint: '198.51.100.10',
          dns: const ['10.10.0.1'],
          address: '10.10.0.2/24',
          serverName: 'server.example',
          remoteCertTlsServer: true,
          ciphers: const ['AES-256-GCM'],
          notAfter: DateTime.utc(2027),
        ),
      );
      expect(openVpn.unroutedSplitTunnelRanges, ['fd00::/8']);
    });
  });

  test('L-Cancel is answered by both native channels', () async {
    for (final channel in [wireGuardChannel, openVpnChannel]) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'cancelConnect');
        return {'cancelled': true};
      });
    }
    expect(await WireGuardBridge().cancelConnect(), isTrue);
    expect(await OpenVpnBridge().cancelConnect(), isTrue);
  });

  test('a native tunnel_active code keeps its reportable category', () {
    final event = DiagnosticSupport.sanitizeNativeEvent({
      'timestamp': '2026-12-05T10:00:00.000Z',
      'area': 'wireguard',
      'event': 'native_error',
      'code': 'tunnel_active',
    });
    expect(event, isNotNull);
    expect(event!['code'], 'login_requires_disconnect');
  });
}
