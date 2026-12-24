// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/openvpn_bridge.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/desktop_platforms.dart';

const certificatePem = '''-----BEGIN CERTIFICATE-----
QUJD
-----END CERTIFICATE-----''';
const tlsCryptV2ClientKey = '''-----BEGIN OpenVPN tls-crypt-v2 client key-----
QUJD
-----END OpenVPN tls-crypt-v2 client key-----''';

Map<String, dynamic> activation({
  String endpoint = '198.51.100.10',
  Object? remoteCertTlsServer = true,
  Object? dns = const ['10.10.0.1'],
  Object? ciphers = const ['AES-256-GCM'],
  String certificate = certificatePem,
  String caCertificate = certificatePem,
  String tlsCryptV2 = tlsCryptV2ClientKey,
  bool dualStack = false,
}) => {
  'device_id': 'device-123',
  'protocol': 'openvpn',
  'certificate_pem': certificate,
  'ca_certificate_pem': caCertificate,
  'tls_crypt_v2_client_key': tlsCryptV2,
  'endpoint': endpoint,
  'dns': dns,
  'address': '10.10.0.2/24',
  'server_name': 'frankfurt-01.openvpn.fuzevpn.internal',
  'remote_cert_tls_server': remoteCertTlsServer,
  'ciphers': ciphers,
  'not_after': '2027-01-01T12:00:00Z',
  if (dualStack) ...{
    'addresses': ['10.10.0.2/24', 'fd42::2/128'],
    'allowed_ips': ['0.0.0.0/0', '::/0'],
    'ip_families': ['ipv4', 'ipv6'],
  },
};

void main() {
  test('lit les protocoles réellement proposés par un emplacement', () {
    final location = Location.fromJson({
      'id': 'frankfurt-01',
      'display_name': 'Frankfurt 1',
      'city': 'Frankfurt',
      'country_code': 'DE',
      'supported_protocols': ['wireguard', 'openvpn'],
      'supported_ip_families': ['ipv4', 'ipv6'],
    });

    expect(location.supportedProtocols, {
      VpnProtocol.wireGuard,
      VpnProtocol.openVpn,
    });
    expect(location.supportedIpFamilies, {IpFamily.ipv4, IpFamily.ipv6});
    expect(location.supportsIpv6, isTrue);
  });

  test('conserve IPv4 pour une réponse historique sans nouveaux champs', () {
    final profile = OpenVpnActivation.fromJson(
      activation(),
      expectedDeviceId: 'device-123',
    );

    expect(profile.effectiveAddresses, ['10.10.0.2/24']);
    expect(profile.allowedIps, isEmpty);
    expect(profile.ipFamilies, [IpFamily.ipv4]);
    expect(profile.supportsIpv6, isFalse);
  });

  test('valide une activation OpenVPN double pile complète', () {
    final profile = OpenVpnActivation.fromJson(
      activation(dualStack: true),
      expectedDeviceId: 'device-123',
    );

    expect(profile.effectiveAddresses, ['10.10.0.2/24', 'fd42::2/128']);
    expect(profile.allowedIps, ['0.0.0.0/0', '::/0']);
    expect(profile.ipFamilies, dualStackIpFamilies);
    expect(profile.supportsIpv6, isTrue);
  });

  test('valide une configuration WireGuard double pile complète', () {
    final payload = <String, dynamic>{
      'device_id': 'device-123',
      'address': '10.10.0.2/24',
      'addresses': ['10.10.0.2/24', 'fd42::2/128'],
      'dns': ['10.10.0.1'],
      'server_public_key': 'public-key',
      'endpoint': '198.51.100.10:51820',
      'allowed_ips': ['0.0.0.0/0', '::/0'],
      'ip_families': ['ipv4', 'ipv6'],
    };
    final configuration = DeviceConfiguration.fromJson(payload);

    expect(configuration.effectiveAddresses, ['10.10.0.2/24', 'fd42::2/128']);
    expect(configuration.supportsIpv6, isTrue);

    for (final invalid in [
      {
        ...payload,
        'ip_families': ['ipv6', 'ipv4'],
      },
      {
        ...payload,
        'addresses': ['10.10.0.2/24', '2001:db8::2/128'],
      },
      {
        ...payload,
        'allowed_ips': ['::/0', '0.0.0.0/0'],
      },
      {...payload}..remove('ip_families'),
    ]) {
      expect(
        () => DeviceConfiguration.fromJson(invalid),
        throwsFormatException,
      );
    }
  });

  test('refuse les combinaisons double pile incohérentes', () {
    final valid = activation(dualStack: true);
    for (final invalid in [
      {
        ...valid,
        'ip_families': ['ipv6', 'ipv4'],
      },
      {
        ...valid,
        'addresses': ['10.10.0.2/24'],
      },
      {
        ...valid,
        'addresses': ['10.10.0.2/24', '2001:db8::2/128'],
      },
      {
        ...valid,
        'addresses': ['10.10.0.2/24', 'fd42::2/64'],
      },
      {
        ...valid,
        'allowed_ips': ['0.0.0.0/0'],
      },
      {...valid}..remove('addresses'),
    ]) {
      expect(
        () =>
            OpenVpnActivation.fromJson(invalid, expectedDeviceId: 'device-123'),
        throwsFormatException,
      );
    }
  });

  test(
    'valide une activation complète sans rendre ses secrets affichables',
    () {
      final profile = OpenVpnActivation.fromJson(
        activation(),
        expectedDeviceId: 'device-123',
      );

      expect(profile.endpoint, '198.51.100.10');
      expect(profile.address, '10.10.0.2/24');
      expect(profile.dns, ['10.10.0.1']);
      expect(profile.notAfter, DateTime.utc(2027, 1, 1, 12));
      expect(profile.toString(), isNot(contains(tlsCryptV2ClientKey)));
      expect(profile.toString(), isNot(contains(certificatePem)));
    },
  );

  test('accepte CRLF et une chaîne de certificats CA', () {
    final crlfCertificate = certificatePem.replaceAll('\n', '\r\n');
    final profile = OpenVpnActivation.fromJson(
      activation(
        certificate: crlfCertificate,
        caCertificate: '$crlfCertificate\r\n$crlfCertificate',
        tlsCryptV2: tlsCryptV2ClientKey.replaceAll('\n', '\r\n'),
      ),
      expectedDeviceId: 'device-123',
    );

    expect(profile.certificatePem, crlfCertificate);
    expect(profile.caCertificatePem, contains('\r\n'));
  });

  test('refuse les détails d’activation incomplets ou incohérents', () {
    for (final invalid in [
      activation(remoteCertTlsServer: false),
      activation(endpoint: 'vpn.example.com'),
      activation(endpoint: '198.51.100.10\u0000\nscript-security 2'),
      activation(dns: const ['2001:db8::1']),
      activation(dns: const ['1.1.1.1\u0000\nscript-security 2']),
      activation(ciphers: const []),
      {...activation(), 'protocol': 'wireguard'},
      {...activation(), 'device_id': 'other-device'},
      {...activation(), 'address': '10.10.0.2/33'},
      {...activation(), 'not_after': 'not-a-date'},
      activation(certificate: '$certificatePem\n</cert>\nscript-security 2'),
      activation(caCertificate: '$certificatePem\n</ca>\nplugin malicious.dll'),
      activation(
        tlsCryptV2: '$tlsCryptV2ClientKey\n</tls-crypt-v2>\nup malicious.cmd',
      ),
      activation(certificate: '$certificatePem\u0000'),
      activation(certificate: certificatePem.replaceFirst('\n', '\r')),
      activation(certificate: '$certificatePem\n$certificatePem'),
      activation(
        tlsCryptV2: tlsCryptV2ClientKey.replaceFirst(
          'OpenVPN tls-crypt-v2 client key',
          'OpenVPN Static key V1',
        ),
      ),
      activation(
        caCertificate:
            '-----BEGIN CERTIFICATE-----\n${'A' * (64 * 1024)}\n-----END CERTIFICATE-----',
      ),
    ]) {
      expect(
        () =>
            OpenVpnActivation.fromJson(invalid, expectedDeviceId: 'device-123'),
        throwsFormatException,
      );
    }
  });

  group('a large set of certificates', () {
    // One certificate of an authority, all slashes: the longest once escaped.
    final block =
        '-----BEGIN CERTIFICATE-----\n${'${'/' * 64}\n' * 30}-----END CERTIFICATE-----\n';
    String bundle(int count) => block * count;
    OpenVpnActivation parse(int count) => OpenVpnActivation.fromJson(
      activation(caCertificate: bundle(count)),
      expectedDeviceId: 'device-123',
    );
    int largestAccepted() {
      var count = 0;
      while (true) {
        try {
          parse(count + 1);
        } on FormatException {
          return count;
        }
        count++;
      }
    }

    test('is refused on macOS before it exceeds a message of the '
        'extension', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      withHostPlatform(HostPlatform.macos);
      final count = largestAccepted();
      expect(count, greaterThan(8));

      const channel = MethodChannel('com.fuzevpn/openvpn');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      Object? arguments;
      messenger.setMockMethodCallHandler(channel, (call) async {
        arguments = call.arguments;
        return null;
      });
      await OpenVpnBridge().importAndConnect(parse(count));
      final json = jsonEncode(arguments);
      final bytes = utf8.encode(json).length + '/'.allMatches(json).length;
      // 64 KiB with the private key, and 16 ranges and 16 domains of up to
      // 253 characters.
      expect(bytes, greaterThan(40 * 1024));
      expect(bytes + 1024 + 16 * 50 + 16 * 260, lessThan(64 * 1024));
    });

    test('keeps the limit of each field on Windows', () {
      withHostPlatform(HostPlatform.windows);
      final count = largestAccepted();
      expect(bundle(count).length, lessThanOrEqualTo(64 * 1024));
      expect(bundle(count + 1).length, greaterThan(64 * 1024));
    });
  });
}
