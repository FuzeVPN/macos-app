// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/amneziawg_models.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';

const _deviceId = 'dev-test-01';
const _locationId = 'test-01';
const _path = '/v1/devices/$_deviceId/profiles/amneziawg';
const _wireGuardPath = '/v1/devices/$_deviceId/profiles/wireguard';
const _publicKey = 'hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=';
const _serverKey = '3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=';
final _headerKey = base64Encode(List.filled(32, 99));
final _wireGuardPublicKey = base64Encode(List.filled(32, 123));

const _privateIpv6 = 'fd0d:295d:995b:1234::2/128';

Map<String, dynamic> amneziaWgProfileJson({
  bool ready = true,
  bool dualStack = false,
}) => {
  'schema_version': 1,
  'protocol': 'amneziawg',
  'protocol_version': '3.1',
  'device_id': _deviceId,
  'location_id': _locationId,
  'state': ready ? 'ready' : 'activating',
  if (ready) ...{
    'endpoint': '192.0.2.10:51821',
    'server_public_key': _serverKey,
    'ip_families': ['ipv4', if (dualStack) 'ipv6'],
    'addresses': ['10.240.0.2/32', if (dualStack) _privateIpv6],
    'allowed_ips': ['0.0.0.0/0', if (dualStack) '::/0'],
    'dns': ['10.240.0.1'],
    'mtu': 1280,
    'persistent_keepalive_seconds': 25,
    'parameters': {
      'S1': 16,
      'S2': 16,
      'S3': 16,
      'S4': 16,
      'H1': '1',
      'H2': '2',
      'H3': '3',
      'H4': '4',
      'HeaderProtectionKey': _headerKey,
      'RandomTrailers': true,
      'DisableCookies': false,
    },
  },
};

Map<String, dynamic> _wireGuardConfiguration({String deviceId = _deviceId}) => {
  'device_id': deviceId,
  'address': '10.10.0.2/24',
  'addresses': ['10.10.0.2/24', 'fd42::2/128'],
  'dns': ['10.10.0.1'],
  'server_public_key': _serverKey,
  'endpoint': '192.0.2.10:51820',
  'allowed_ips': ['0.0.0.0/0', '::/0'],
  'ip_families': ['ipv4', 'ipv6'],
};

Future<ApiClient> _serve(Future<void> Function(HttpRequest) handler) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((request) async {
    request.response.headers.set(HttpHeaders.cacheControlHeader, 'no-store');
    try {
      await handler(request);
    } finally {
      await request.response.close();
    }
  });
  final api = ApiClient(baseUri: Uri.parse('http://127.0.0.1:${server.port}'));
  addTearDown(() async {
    api.close();
    await server.close(force: true);
  });
  return api;
}

void main() {
  test('the common catalogue requires the local wire version and IPv4', () async {
    Map<String, Object?> location(
      String id, {
      List<String> protocols = const ['wireguard', 'openvpn', 'amneziawg'],
      Object? capabilities,
    }) => {
      'id': id,
      'city': 'Ville de test',
      'country_code': 'FR',
      'display_name': id,
      'supported_protocols': protocols,
      'supported_ip_families': ['ipv4', 'ipv6'],
      'p2p_allowed': false,
      if (capabilities != null) 'protocol_capabilities': capabilities,
    };
    Map<String, Object?> amneziaWg(List<Object?> versions, Object? families) =>
        {
          'amneziawg': {
            'protocol_versions': versions,
            'supported_ip_families': families,
          },
        };

      var requests = 0;
      final api = await _serve((request) async {
        requests++;
        expect(request.method, 'GET');
        expect(request.uri.path, '/v1/locations');
        expect(request.headers.value(HttpHeaders.authorizationHeader), isNull);
        request.response.write(
          jsonEncode({
            'locations': [
              location(
                _locationId,
                capabilities: amneziaWg(['4.0', '3.1'], ['ipv4', 'ipv6']),
              ),
              location('ipv4-only', capabilities: amneziaWg(['3.1'], ['ipv4'])),
              location(
                'amneziawg-only',
                protocols: ['amneziawg'],
                capabilities: amneziaWg(['3.1'], ['ipv4']),
              ),
              location('legacy-location')..remove('supported_protocols'),
              location('empty-protocols', protocols: []),
              location('unknown-protocol', protocols: ['future']),
              location(
                'unsupported-amneziawg-only',
                protocols: ['amneziawg'],
                capabilities: amneziaWg(['4.0'], ['ipv4']),
              ),
              location(
                'other-version',
                capabilities: amneziaWg(['3.0', '4.0'], ['ipv4']),
              ),
              location('ipv6-only', capabilities: amneziaWg(['3.1'], ['ipv6'])),
              // The capabilities alone never add a protocol the entry omits.
              location(
                'not-advertised',
                protocols: ['wireguard', 'openvpn'],
                capabilities: amneziaWg(['3.1'], ['ipv4']),
              ),
              location('no-capabilities'),
              location(
                'malformed-version',
                capabilities: amneziaWg([3.1], ['ipv4']),
              ),
              location(
                'malformed-families',
                capabilities: amneziaWg(['3.1'], 'ipv4'),
              ),
              location('malformed-capabilities', capabilities: ['amneziawg']),
            ],
          }),
        );
      });

      const legacy = {VpnProtocol.wireGuard, VpnProtocol.openVpn};
      final locations = await api.locations();
      final protocols = {
        for (final location in locations)
          location.id: location.supportedProtocols,
      };
      expect(requests, 1);
      // Only a usable entry that announces IPv6 for AmneziaWG itself receives
      // dual-stack requests; the root families describe the other protocols.
      expect(
        [
          for (final location in locations)
            if (location.amneziaWgDualStack) location.id,
        ],
        [_locationId],
      );
      expect(protocols, {
        _locationId: {...legacy, VpnProtocol.amneziaWg},
        'ipv4-only': {...legacy, VpnProtocol.amneziaWg},
        'amneziawg-only': {VpnProtocol.amneziaWg},
        'legacy-location': {VpnProtocol.wireGuard},
        'other-version': legacy,
        'ipv6-only': legacy,
        'not-advertised': legacy,
        'no-capabilities': legacy,
        'malformed-version': legacy,
        'malformed-families': legacy,
        'malformed-capabilities': legacy,
      });
    },
  );

  test('enrolls, polls, attaches and revokes a dedicated profile', () async {
    const requestBody = {
      'public_key': _publicKey,
      'protocol_version': '3.1',
      'ip_families': ['ipv4'],
    };
    var calls = 0;
    final api = await _serve((request) async {
      expect(
        request.headers.value(HttpHeaders.authorizationHeader),
        'Bearer session',
      );
      expect(request.headers.value(HttpHeaders.cacheControlHeader), 'no-store');
      switch (++calls) {
        case 1:
          expect(request.method, 'POST');
          expect(request.uri.path, '/v1/devices');
          expect(jsonDecode(await utf8.decoder.bind(request).join()), {
            'protocol': 'amneziawg',
            'name': 'Windows test',
            'location_id': _locationId,
            ...requestBody,
          });
          request.response.statusCode = HttpStatus.accepted;
          request.response.headers.set(HttpHeaders.locationHeader, _path);
          request.response.headers.set(HttpHeaders.retryAfterHeader, '3');
          request.response.write(
            jsonEncode(amneziaWgProfileJson(ready: false)),
          );
        case 2:
          expect(request.method, 'GET');
          expect(request.uri.path, _path);
          request.response.write(jsonEncode(amneziaWgProfileJson()));
        case 3:
          expect(request.method, 'POST');
          expect(request.uri.path, _path);
          expect(
            jsonDecode(await utf8.decoder.bind(request).join()),
            requestBody,
          );
          request.response.write(jsonEncode(amneziaWgProfileJson()));
        case 4:
          expect(request.method, 'DELETE');
          expect(request.uri.path, _path);
          request.response.statusCode = HttpStatus.noContent;
      }
    });
    final pending = await api.createAmneziaWgDevice(
      token: 'session',
      name: 'Windows test',
      publicKey: _publicKey,
      locationId: _locationId,
    );
    expect(pending.deviceId, _deviceId);
    expect(pending.locationId, _locationId);
    expect(pending.ready, isFalse);
    expect(pending.createdByRequest, isFalse);
    expect(pending.configuration, isNull);
    expect(pending.retryAfterSeconds, 3);

    final active = await api.getAmneziaWgProfile(
      token: 'session',
      deviceId: _deviceId,
    );
    expect(active.ready, isTrue);
    expect(active.createdByRequest, isFalse);
    expect(active.configuration!.channelArguments, {
      'deviceId': _deviceId,
      'addresses': ['10.240.0.2/32'],
      'dns': ['10.240.0.1'],
      'serverPublicKey': _serverKey,
      'endpoint': '192.0.2.10:51821',
      'allowedIps': ['0.0.0.0/0'],
      'mtu': 1280,
      'persistentKeepaliveSeconds': 25,
      'parameters': amneziaWgProfileJson()['parameters'],
    });
    expect(
      (await api.attachAmneziaWgProfile(
        token: 'session',
        deviceId: _deviceId,
        publicKey: _publicKey,
        locationId: _locationId,
      )).ready,
      isTrue,
    );
    await api.revokeAmneziaWgProfile(token: 'session', deviceId: _deviceId);
    expect(calls, 4);
  });

  test(
    'only a 201 enrollment confirms creation of an AmneziaWG profile',
    () async {
      var calls = 0;
      final api = await _serve((request) async {
        expect(request.method, 'POST');
        request.response
          ..statusCode = ++calls == 1 ? HttpStatus.created : HttpStatus.ok
          ..write(jsonEncode(amneziaWgProfileJson()));
      });
      for (final created in [true, false]) {
        final profile = await api.attachAmneziaWgProfile(
          token: 'session',
          deviceId: _deviceId,
          publicKey: _publicKey,
          locationId: _locationId,
        );
        expect(profile.createdByRequest, created);
      }
    },
  );

  test(
    'attaches and reuses WireGuard on an existing AmneziaWG device',
    () async {
      var calls = 0;
      final api = await _serve((request) async {
        expect(request.method, 'POST');
        expect(request.uri.path, _wireGuardPath);
        expect(
          request.headers.value(HttpHeaders.authorizationHeader),
          'Bearer session',
        );
        final creating = ++calls == 1;
        expect(jsonDecode(await utf8.decoder.bind(request).join()), {
          'public_key': _wireGuardPublicKey,
          if (creating) 'ip_families': ['ipv4', 'ipv6'],
        });
        request.response
          ..statusCode = creating ? HttpStatus.created : HttpStatus.ok
          ..write(jsonEncode(_wireGuardConfiguration()));
      });

      for (final ipFamilies in [dualStackIpFamilies, null]) {
        final profile = await api.attachWireGuardProfile(
          token: 'session',
          deviceId: _deviceId,
          publicKey: _wireGuardPublicKey,
          ipFamilies: ipFamilies,
        );
        expect(profile.deviceId, _deviceId);
        expect(profile.supportsIpv6, isTrue);
      }
      expect(calls, 2);
    },
  );

  test('rejects a WireGuard attachment issued for another device', () async {
    final api = await _serve((request) async {
      request.response
        ..statusCode = HttpStatus.created
        ..write(jsonEncode(_wireGuardConfiguration(deviceId: 'other-device')));
    });

    await expectLater(
      api.attachWireGuardProfile(
        token: 'session',
        deviceId: _deviceId,
        publicKey: _wireGuardPublicKey,
      ),
      throwsA(
        isA<ApiException>().having(
          (error) => error.errorCode,
          'code',
          'invalid_device_configuration',
        ),
      ),
    );
  });

  test(
    'propagates a conflicting WireGuard public key without a fallback',
    () async {
      final requests = <String>[];
      final api = await _serve((request) async {
        requests.add('${request.method} ${request.uri.path}');
        request.response
          ..statusCode = HttpStatus.conflict
          ..write(jsonEncode({'error': 'wireguard_profile_exists'}));
      });

      await expectLater(
        api.attachWireGuardProfile(
          token: 'session',
          deviceId: _deviceId,
          publicKey: _wireGuardPublicKey,
        ),
        throwsA(
          isA<ApiException>().having(
            (error) => error.errorCode,
            'code',
            'wireguard_profile_exists',
          ),
        ),
      );
      expect(requests, ['POST $_wireGuardPath']);
    },
  );

  test('a dual-stack request returns both families of the tunnel', () async {
    final api = await _serve((request) async {
      expect(request.method, 'POST');
      expect(request.uri.path, _path);
      expect(jsonDecode(await utf8.decoder.bind(request).join()), {
        'public_key': _publicKey,
        'protocol_version': '3.1',
        'ip_families': ['ipv4', 'ipv6'],
      });
      request.response.write(
        jsonEncode(amneziaWgProfileJson(dualStack: true)),
      );
    });
    final configuration = (await api.attachAmneziaWgProfile(
      token: 'session',
      deviceId: _deviceId,
      publicKey: _publicKey,
      locationId: _locationId,
      dualStack: true,
    )).configuration!;
    expect(configuration.dualStack, isTrue);
    expect(configuration.channelArguments, {
      'deviceId': _deviceId,
      'addresses': ['10.240.0.2/32', _privateIpv6],
      'dns': ['10.240.0.1'],
      'serverPublicKey': _serverKey,
      'endpoint': '192.0.2.10:51821',
      'allowedIps': ['0.0.0.0/0', '::/0'],
      'mtu': 1280,
      'persistentKeepaliveSeconds': 25,
      'parameters': amneziaWgProfileJson()['parameters'],
    });
    expect(
      AmneziaWgProfile.fromJson(amneziaWgProfileJson()).configuration!.dualStack,
      isFalse,
    );
  });

  test(
    'a dual-stack profile keeps its families, addresses and routes aligned',
    () {
      for (final fields in <Map<String, Object>>[
        {
          'ip_families': ['ipv4'],
        },
        {
          'ip_families': ['ipv6', 'ipv4'],
        },
        {
          'ip_families': ['ipv4', 'ipv6', 'ipv6'],
        },
        {
          'addresses': ['10.240.0.2/32'],
        },
        {
          'addresses': [_privateIpv6, '10.240.0.2/32'],
        },
        {
          'addresses': ['10.240.0.2/32', '2001:db8::2/128'],
        },
        {
          'addresses': ['10.240.0.2/32', 'fd0d:295d:995b:1234::2/64'],
        },
        {
          'addresses': ['10.240.0.2/32', 'fe80::2%7/128'],
        },
        {
          'addresses': ['10.240.0.2/32', 'fd0d::10.240.0.2/128'],
        },
        {
          'addresses': ['10.240.0.2/32', '10.240.0.3/32'],
        },
        {
          'allowed_ips': ['0.0.0.0/0'],
        },
        {
          'allowed_ips': ['::/0', '0.0.0.0/0'],
        },
        {
          'allowed_ips': ['0.0.0.0/0', 'fd00::/8'],
        },
        {
          'dns': ['fd0d:295d:995b:1234::1'],
        },
        {'endpoint': '[2001:db8::1]:51821'},
      ]) {
        expect(
          () => AmneziaWgProfile.fromJson({
            ...amneziaWgProfileJson(dualStack: true),
            ...fields,
          }),
          throwsFormatException,
          reason: '${fields.keys.single}: ${fields.values.single}',
        );
      }
      // The IPv6 route alone never rides on an IPv4 profile.
      expect(
        () => AmneziaWgProfile.fromJson({
          ...amneziaWgProfileJson(),
          'allowed_ips': ['0.0.0.0/0', '::/0'],
        }),
        throwsFormatException,
      );
    },
  );

  test('profile validation rejects mismatched and unsupported data', () {
    for (final fields in <Map<String, Object>>[
      {'schema_version': 2},
      {'protocol_version': '3.0'},
      {'device_id': 'another-device'},
      {'location_id': 'another-location'},
      {'state': 'blocked'},
      {'endpoint': 'example.invalid:51821'},
      {'endpoint': '[2001:db8::1]:51821'},
      {'endpoint': '192.0.2.10:51820'},
      {'server_public_key': 'incorrect'},
      {
        'dns': ['2001:db8::1'],
      },
      {
        'ip_families': ['ipv4', 'ipv6'],
      },
      {
        'addresses': ['10.240.0.2/24'],
      },
      {
        'allowed_ips': ['10.240.0.0/16'],
      },
      {'mtu': 1500},
      {'persistent_keepalive_seconds': -1},
    ]) {
      expect(
        () => AmneziaWgProfile.fromJson(
          {...amneziaWgProfileJson(), ...fields},
          expectedDeviceId: _deviceId,
          expectedLocationId: _locationId,
        ),
        throwsFormatException,
        reason: fields.keys.single,
      );
    }
    for (final field in <String, Object>{
      'unknown': 1,
      'S1': 16.0,
      'H2': '1',
      'H3': '4294967296',
      'H4': '1-100',
      'HeaderProtectionKey': 'invalid',
      'RandomTrailers': false,
      'DisableCookies': true,
    }.entries) {
      final json = amneziaWgProfileJson();
      (json['parameters'] as Map<String, Object>)[field.key] = field.value;
      expect(
        () => AmneziaWgProfile.fromJson(json),
        throwsFormatException,
        reason: field.key,
      );
    }
  });

  test(
    'rejects cached or redirected profile data and keeps a safe 500 reference',
    () async {
      var calls = 0;
      final api = await _serve((request) async {
        switch (++calls) {
          case 1:
            request.response.headers.set(
              HttpHeaders.cacheControlHeader,
              'max-age=60',
            );
            request.response.write(jsonEncode(amneziaWgProfileJson()));
          case 2:
            request.response.statusCode = HttpStatus.accepted;
            request.response.headers.set(
              HttpHeaders.locationHeader,
              'https://other.invalid$_path',
            );
            request.response.headers.set(HttpHeaders.retryAfterHeader, '2');
            request.response.write(
              jsonEncode(amneziaWgProfileJson(ready: false)),
            );
          case 3:
            request.response.statusCode = HttpStatus.internalServerError;
            request.response.write(
              '{"error":"server_error","request_id":"req-test-01"}',
            );
        }
      });
      Future<AmneziaWgProfile> create() => api.createAmneziaWgDevice(
        token: 'session',
        name: 'Windows test',
        publicKey: _publicKey,
        locationId: _locationId,
      );
      final invalid = isA<ApiException>().having(
        (error) => error.errorCode,
        'code',
        'invalid_amneziawg_profile',
      );
      await expectLater(create(), throwsA(invalid));
      await expectLater(create(), throwsA(invalid));
      await expectLater(
        create(),
        throwsA(
          isA<ApiException>().having(
            (error) => error.serverRequestId,
            'server reference',
            'req-test-01',
          ),
        ),
      );
    },
  );
}
