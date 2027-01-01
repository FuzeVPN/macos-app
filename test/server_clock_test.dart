// SPDX-License-Identifier: MPL-2.0
// What an exchange with the service tells of this computer's date.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/api_client.dart';

const _fixture = 'test/fixtures/tls-trust';

Future<ApiClient> _tlsClient(
  DateTime Function() clock, {
  String certificate = 'server-certificate.pem',
}) async {
  final server = await HttpServer.bindSecure(
    InternetAddress.loopbackIPv4,
    0,
    SecurityContext()
      ..useCertificateChain('$_fixture/$certificate')
      ..usePrivateKey('$_fixture/server-private-key.pem'),
  );
  addTearDown(() => server.close(force: true));
  server.listen((request) => request.response.close());
  final api = ApiClient(
    baseUri: Uri.parse('https://api-bootstrap.invalid:${server.port}'),
    resolveApiAddresses: () async => ['127.0.0.1'],
    // Refuses the certificate for another reason than its date, as macOS
    // does when it reports every reason as the same one.
    securityContext: SecurityContext(withTrustedRoots: false),
    retryAfterClock: clock,
  );
  addTearDown(api.close);
  return api;
}

void main() {
  test('a certificate refused before its first day tells a wrong date, until '
      'the date is changed', () async {
    // The certificate of the fixture starts in 2020.
    var now = DateTime.utc(2001);
    final api = await _tlsClient(() => now);
    expect(api.clockLooksWrong, isFalse);
    await expectLater(api.locations(), throwsA(isA<HandshakeException>()));
    expect(api.clockLooksWrong, isTrue);
    now = DateTime.utc(2026, 12, 23);
    expect(api.clockLooksWrong, isFalse);
  });

  test('a certificate refused within its dates says nothing of them', () async {
    final api = await _tlsClient(() => DateTime.utc(2026, 12, 23));
    await expectLater(api.locations(), throwsA(isA<HandshakeException>()));
    expect(api.clockLooksWrong, isFalse);
  });

  test('the expired certificate of a captive portal says nothing of the '
      'date', () async {
    // Made by the box itself, and out of date since 2021.
    final api = await _tlsClient(
      () => DateTime.utc(2026, 12, 23),
      certificate: 'expired-portal-certificate.pem',
    );
    await expectLater(api.locations(), throwsA(isA<HandshakeException>()));
    expect(api.clockLooksWrong, isFalse);
  });

  test('an answer dated from another day tells a wrong date', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    final served = DateTime.utc(2026, 12, 23, 12);
    server.listen((request) async {
      request.response.headers
        ..contentType = ContentType.json
        ..date = served;
      request.response.write('{"locations":[]}');
      await request.response.close();
    });
    var now = served.subtract(const Duration(days: 1));
    final api = ApiClient(
      baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
      retryAfterClock: () => now,
    );
    addTearDown(api.close);
    await api.locations();
    expect(api.clockLooksWrong, isTrue);
    now = served.add(const Duration(minutes: 2));
    await api.locations();
    expect(api.clockLooksWrong, isFalse);
  });

  test(
    'an answer kept by two caches is read, and says nothing of the date',
    () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => server.close(force: true));
      server.listen((request) async {
        request.response.headers
          ..contentType = ContentType.json
          ..date = DateTime.utc(2026, 12, 23)
          ..noFolding(HttpHeaders.ageHeader)
          ..add(HttpHeaders.ageHeader, '86400')
          ..add(HttpHeaders.ageHeader, '60');
        request.response.write('{"locations":[]}');
        await request.response.close();
      });
      final api = ApiClient(
        baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
        retryAfterClock: () => DateTime.utc(2026, 12, 24),
      );
      addTearDown(api.close);
      expect(await api.locations(), isEmpty);
      expect(api.clockLooksWrong, isFalse);
    },
  );
}
