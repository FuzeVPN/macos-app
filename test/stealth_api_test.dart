// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/stealth_models.dart';

const _device = 'dev_fixture';
const _version = '26.11.10';
const _transports = ['vless-reality-raw', 'vless-reality-xhttp'];
const _availability = {
  'available': true,
  'location_ids': <String>[],
  'transports': _transports,
  'engine': {'name': 'xray-core', 'min_version': '26.11.9'},
};
final _raw = {
  'type': 'vless-reality-raw',
  'uuid': 'fa4513a8-5509-41e1-890a-d22a4ab22593',
  'server_name': 'www.example.test',
  'public_key': base64Url.encode(List.filled(32, 123)).replaceAll('=', ''),
  'short_id': 'ab12',
  'fingerprint': 'chrome',
};
final _xhttp = {
  ..._raw,
  'type': 'vless-reality-xhttp',
  'path': '/test_a-1',
  'mode': 'auto',
};
final _entry = {
  'entry_id': 'ent_0123456789abcdef01234567',
  'address': '203.0.113.24',
  'port': 443,
  'transports': [_raw],
};
final _grant = {
  'device_id': _device,
  'wireguard': {'persistent_keepalive': 25},
  'entries': [_entry],
  'policy': {'max_parallel_connections': 3, 'order': 'as_listed'},
  'refresh_after': '2030-12-05T10:00:00Z',
  'valid_until': '2030-12-16T10:00:00Z',
};

Future<ApiClient> _serve(
  void Function(HttpRequest request, String body) respond, {
  int maxResponseBytes = 4096,
}) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  addTearDown(() => server.close(force: true));
  server.listen((request) async {
    try {
      final body = await utf8.decoder.bind(request).join();
      request.response.headers.set(HttpHeaders.cacheControlHeader, 'no-store');
      respond(request, body);
    } finally {
      await request.response.close();
    }
  });
  final api = ApiClient(
    baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
    maxResponseBytes: maxResponseBytes,
  );
  addTearDown(api.close);
  return api;
}

void main() {
  test('Xray versions use three bounded numeric components', () {
    final status = StealthAvailability.fromJson(_availability);
    for (final version in ['26.11.9', '26.11.10', '027.0.0', '26.12.0']) {
      expect(status.supportsEngine(version), isTrue);
    }
    for (final version in [
      '26.11.8',
      '26.9.90',
      '27.0',
      '27.0.0000',
      'v27.0.0',
    ]) {
      expect(status.supportsEngine(version), isFalse);
    }
    expect(
      () => StealthAvailability.fromJson({
        ..._availability,
        'engine': {'name': 'other', 'min_version': '1.0.0'},
      }),
      throwsFormatException,
    );
    expect(
      () =>
          StealthAvailability.fromJson({..._availability, 'available': false}),
      throwsFormatException,
    );
  });

  test('cache round trip keeps entry, transport and address priorities', () {
    final first = {
      ..._entry,
      'address_ipv6': '2001:db8::24',
      'transports': [_xhttp, _raw],
    };
    final second = {
      ..._entry,
      'entry_id': 'ent_0123456789abcdef01234568',
      'address': '203.0.113.25',
    };
    final before = StealthGrant.fromJson({
      ..._grant,
      'entries': [first, second],
    });
    final cached = StealthGrant.fromJson(
      jsonDecode(jsonEncode(before)) as Map<String, dynamic>,
      expectedDeviceId: _device,
    );
    final attempts = cached.attempts;
    expect(attempts.map((a) => (a['type'], a['address'])), [
      ('vless-reality-raw', '203.0.113.24'),
      ('vless-reality-raw', '2001:db8::24'),
      ('vless-reality-xhttp', '203.0.113.24'),
      ('vless-reality-xhttp', '2001:db8::24'),
      ('vless-reality-raw', '203.0.113.25'),
    ]);
    expect(attempts[0].containsKey('path'), isFalse);
    expect(attempts[0]['persistentKeepalive'], 25);
    expect(attempts[0]['maxParallelConnections'], 3);
    expect(attempts[2]['path'], _xhttp['path']);
    expect(attempts[2]['mode'], 'auto');
    expect(attempts[2]['publicKey'], _xhttp['public_key']);
    expect(attempts[2]['serverName'], _xhttp['server_name']);
    expect(cached.sameCredentials(before), isTrue);
    final renewed = StealthGrant.fromJson({
      ..._grant,
      'entries': [second, first],
      'refresh_after': _grant['valid_until'],
    });
    expect(cached.sameCredentials(renewed), isTrue);
    expect(cached.sameAttempts(renewed), isTrue);
    final rotated = StealthGrant.fromJson({
      ..._grant,
      'entries': [
        first,
        {
          ...second,
          'transports': [
            {..._raw, 'short_id': 'ff'},
          ],
        },
      ],
    });
    expect(cached.sameCredentials(rotated), isFalse);
    expect(cached.sameAttempts(rotated), isFalse);
  });

  test('a change to a transport matters even with stable credentials', () {
    StealthGrant grant(Map<String, Object> overrides) => StealthGrant.fromJson({
      ..._grant,
      'entries': [
        {
          ..._entry,
          'transports': [_xhttp],
          ...overrides,
        },
      ],
    });

    final old = grant({});
    for (final change in [
      {'address': '203.0.113.99'},
      {'address_ipv6': '2001:db8::1'},
      {'port': 8443},
      for (final transport in [
        _raw,
        {..._xhttp, 'path': '/alternate'},
        {..._xhttp, 'server_name': 'relay.example.test'},
        {..._xhttp, 'public_key': 'A' * 43},
      ])
        {'transports': [transport]},
    ]) {
      final moved = grant(change);
      expect(old.sameCredentials(moved), isTrue);
      expect(old.sameAttempts(moved), isFalse);
    }
  });

  test('the runner, extension and Dart agree on Stealth relay IPs', () {
    final corpus = jsonDecode(
      File('test/fixtures/stealth_relay_addresses.json').readAsStringSync(),
    ) as Map<String, dynamic>;
    final addresses = (corpus['addresses'] as Map).cast<String, bool>();
    expect(addresses, isNotEmpty);
    for (final item in addresses.entries) {
      StealthGrant parse() => StealthGrant.fromJson({
        ..._grant,
        'entries': [
          _entry,
          {
            ..._entry,
            'entry_id': 'secondary',
            if (item.key.contains(':'))
              'address_ipv6': item.key
            else
              'address': item.key,
          },
        ],
      });
      if (item.value) {
        expect(parse().attempts.last['address'], item.key);
      } else {
        expect(parse, throwsFormatException, reason: item.key);
      }
    }
  });

  test('reject unsafe relay details without reflecting credentials', () {
    final invalid = throwsA(
      isA<FormatException>().having((e) => e.source, 'source', isNull),
    );
    for (final transport in [
      {..._raw, 'type': 'unrequested'},
      {..._raw, 'uuid': '00000000-0000-0000-0000-000000000000'},
      {..._raw, 'short_id': 'abc'},
      {..._raw, 'public_key': '${"A" * 42}B'},
      {..._raw, 'server_name': 'example.fuzevpn.com'},
      {..._raw, 'server_name': '127.0.0.1'},
      {..._raw, 'fingerprint': 'other'},
      {..._raw, 'path': '/extra'},
      {..._xhttp, 'path': '/../invalid'},
      {..._xhttp, 'mode': 'other'},
    ]) {
      expect(
        () => StealthGrant.fromJson({
          ..._grant,
          'entries': [
            {
              ..._entry,
              'transports': [transport],
            },
          ],
        }),
        invalid,
      );
    }
    for (final entry in [
      {..._entry, 'port': 65536},
      {..._entry, 'address': '127.0.0.1'},
      {..._entry, 'address': '203.0.113.24:443'},
      {..._entry, 'address_ipv6': '::ffff:7f00:1'},
      {..._entry, 'address_ipv6': 'fe80::1%1'},
      {..._entry, 'address_ipv6': '::1'},
      {
        ..._entry,
        'transports': [_raw, _raw],
      },
    ]) {
      expect(
        () => StealthGrant.fromJson({
          ..._grant,
          'entries': [entry],
        }),
        invalid,
      );
    }
    for (final grant in [
      {..._grant, 'entries': []},
      {
        ..._grant,
        'entries': [_entry, _entry],
      },
      {
        ..._grant,
        'policy': {'order': 'as_listed', 'max_parallel_connections': 4},
      },
      {
        ..._grant,
        'wireguard': {'persistent_keepalive': 0},
      },
      {..._grant, 'refresh_after': '2030-02-31T12:00:00Z'},
      {..._grant, 'valid_until': '2030-12-01T10:00:00Z'},
      {..._grant, 'valid_until': '2030-12-16T10:00:00'},
    ]) {
      expect(() => StealthGrant.fromJson(grant), invalid);
    }
  });

  test(
    'an existing device can request entries with no open locations',
    () async {
      var calls = 0;
      final api = await _serve((request, body) {
        expect(
          request.headers.value(HttpHeaders.authorizationHeader),
          'Bearer session',
        );
        expect(
          request.headers.value(HttpHeaders.cacheControlHeader),
          'no-store',
        );
        if (++calls == 1) {
          expect(request.method, 'GET');
          expect(request.uri.toString(), '/v1/me/stealth');
          expect(body, isEmpty);
          request.response.write(jsonEncode(_availability));
        } else {
          expect(request.method, 'POST');
          expect(request.uri.toString(), '/v1/devices/$_device/stealth');
          expect(jsonDecode(body), {
            'transports': _transports,
            'engine_version': _version,
          });
          request.response.write(jsonEncode(_grant));
        }
      });
      final status = await api.getStealth('session');
      expect(status.available, isTrue);
      expect(status.locationIds, isEmpty);
      expect(status.supportsEngine(_version), isTrue);
      final grant = await api.requestStealth(
        'session',
        deviceId: _device,
        engineVersion: _version,
      );
      expect(grant.toJson(), _grant);
      expect(calls, 2);
    },
  );

  test('disabled availability has no other fields', () async {
    final api = await _serve((request, _) {
      request.response.write('{"available":false}');
    });
    expect((await api.getStealth('session')).available, isFalse);
  });

  test(
    'both routes require HTTP 200 and no-store and reject invalid replies',
    () async {
      var calls = 0;
      final api = await _serve((request, _) {
        final get = request.method == 'GET';
        switch (calls++ ~/ 2) {
          case 0:
            request.response.headers.removeAll(HttpHeaders.cacheControlHeader);
          case 1:
            request.response.statusCode = HttpStatus.created;
          case 2:
            request.response.write(
              get
                  ? '{"secret":'
                  : jsonEncode({..._grant, 'device_id': 'dev_other'}),
            );
            return;
        }
        request.response.write(jsonEncode(get ? _availability : _grant));
      });
      final invalid = throwsA(
        isA<ApiException>().having(
          (e) => e.statusCode,
          'status',
          HttpStatus.badGateway,
        ),
      );
      for (var i = 0; i < 3; i++) {
        await expectLater(api.getStealth('session'), invalid);
        await expectLater(
          api.requestStealth(
            'session',
            deviceId: _device,
            engineVersion: _version,
          ),
          invalid,
        );
      }
    },
  );

  test('HTTP status and Retry-After survive unreadable error bodies', () async {
    final api = await _serve((request, _) {
      if (request.method == 'GET') {
        request.response
          ..statusCode = HttpStatus.notFound
          ..add([0xff]);
      } else {
        request.response
          ..statusCode = HttpStatus.tooManyRequests
          ..headers.set(HttpHeaders.retryAfterHeader, '17')
          ..write('oversized response');
      }
    }, maxResponseBytes: 8);
    await expectLater(
      api.getStealth('session'),
      throwsA(isA<ApiException>().having((e) => e.statusCode, 'status', 404)),
    );
    await expectLater(
      api.requestStealth('session', deviceId: _device, engineVersion: _version),
      throwsA(
        isA<ApiException>()
            .having((e) => e.statusCode, 'status', 429)
            .having((e) => e.retryAfterSeconds, 'retry delay', 17),
      ),
    );
  });

  test('the device refusal retains its stable error code', () async {
    final api = await _serve((request, _) {
      request.response
        ..statusCode = HttpStatus.conflict
        ..write('{"error":"stealth_engine_outdated"}');
    });
    await expectLater(
      api.requestStealth('session', deviceId: _device, engineVersion: _version),
      throwsA(
        isA<ApiException>()
            .having((e) => e.statusCode, 'status', 409)
            .having((e) => e.errorCode, 'error', 'stealth_engine_outdated'),
      ),
    );
  });
}
