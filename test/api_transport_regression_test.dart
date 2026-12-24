// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';

void main() {
  for (final browser in [false, true]) {
    final method = browser ? 'browser exchange' : 'email login';
    test('$method accepts printable tokens at both size boundaries', () async {
      Object? token;
      final fixture = await _sessionServer(() => token);
      addTearDown(fixture.close);
      for (final value in ['!', '~', List.filled(8192, 't').join()]) {
        token = value;
        expect((await _authenticate(fixture.api, browser)).accessToken, value);
      }
    });
    test('$method rejects malformed and oversized session tokens', () async {
      Object? token;
      final fixture = await _sessionServer(() => token);
      addTearDown(fixture.close);
      for (final value in [
        null,
        42,
        '',
        'synthetic token',
        'synthetic\ntoken',
        'synthetic\rtoken',
        'synthetic\u0000token',
        'synthetic\u007ftoken',
        'synthetic-é',
        List.filled(8193, 't').join(),
      ]) {
        token = value;
        await expectLater(
          _authenticate(fixture.api, browser),
          browser
              ? throwsA(
                  isA<ApiException>().having(
                    (error) => error.errorCode,
                    'code',
                    'browser_auth_invalid_response',
                  ),
                )
              : throwsFormatException,
        );
      }
    });
  }

  for (final stage in _FailureStage.values) {
    test(
      'aborts an opened request after any failure during ${stage.name}',
      () async {
        for (final error in [
          const FormatException('synthetic'),
          StateError('synthetic'),
          const SocketException('synthetic'),
          const ApiException(statusCode: 502, errorCode: 'synthetic_failure'),
        ]) {
          // The client under test closes or aborts it; the test checks which.
          // ignore: close_sinks
          final request = _FailingRequest(stage, error);
          final api = ApiClient(
            client: _FailingClient(request),
            baseUri: Uri.parse('http://127.0.0.1'),
          );
          addTearDown(api.close);
          await expectLater(
            api.login(
              email: 'synthetic@example.invalid',
              password: 'synthetic',
            ),
            throwsA(same(error)),
          );
          expect(request.aborted, isTrue);
        }
      },
    );
  }

  test(
    'invalid bearer closes the TCP transport without sending HTTP',
    () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final peerClosed = Completer<void>();
      var bytesSeen = 0;
      server.listen((socket) {
        addTearDown(socket.destroy);
        var responded = false;
        socket.listen(
          (data) async {
            bytesSeen += data.length;
            if (responded) return;
            responded = true;
            const body = '{"locations":[]}';
            socket.write(
              'HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n'
              'Connection: close\r\n\r\n$body',
            );
            await socket.close();
          },
          onDone: () {
            if (!peerClosed.isCompleted) peerClosed.complete();
          },
          onError: (Object _) {
            if (!peerClosed.isCompleted) peerClosed.complete();
          },
        );
      });
      final api = ApiClient(
        baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
        requestTimeout: const Duration(seconds: 2),
      );
      addTearDown(api.close);
      await expectLater(api.me('synthetic\ninvalid'), throwsFormatException);
      await peerClosed.future.timeout(const Duration(seconds: 1));
      expect(bytesSeen, 0);
      expect(await api.locations(), isEmpty);
    },
  );

  test('a read repeats once when its kept connection was closed', () async {
    final fixture = await _closingServer();
    addTearDown(fixture.close);
    expect(await fixture.api.locations(), isEmpty);
    // The kept connection dies under this request; another one answers it.
    expect(await fixture.api.locations(), isEmpty);
    expect(fixture.connections(), 2);
    expect(fixture.requests(), 3);
  });

  test('a request that changes state is never sent twice', () async {
    final fixture = await _closingServer();
    addTearDown(fixture.close);
    expect(await fixture.api.locations(), isEmpty);
    await expectLater(
      fixture.api.login(email: 'synthetic@example.invalid', password: 's'),
      throwsA(isA<HttpException>()),
    );
    expect(fixture.connections(), 1);
    expect(fixture.requests(), 2);
  });

  test('a changed network path never swallows the next request', () async {
    final fixture = await _silencedServer();
    addTearDown(fixture.close);
    final api = fixture.api;
    await api.login(email: 'synthetic@example.invalid', password: 's');
    // The suspended tunnel takes the kept connection with it: what is sent
    // on it is neither delivered nor refused.
    fixture.silence();
    api.resetConnections();
    await api.login(email: 'synthetic@example.invalid', password: 's');
    expect(fixture.connections(), 2);
    expect(fixture.swallowed(), 0);
  });

  test('the date of an answer tells how far the clock of the server is', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    DateTime? date;
    var age = false;
    server.listen((request) async {
      await request.drain<void>();
      final headers = request.response.headers
        ..contentType = ContentType.json
        ..removeAll(HttpHeaders.dateHeader);
      if (date != null) headers.date = date;
      if (age) headers.set(HttpHeaders.ageHeader, '7200');
      request.response.write('{"locations":[]}');
      await request.response.close();
    });
    final now = DateTime.utc(2026, 12, 23, 12);
    final api = ApiClient(
      baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
      retryAfterClock: () => now,
    );
    addTearDown(api.close);
    await api.locations();
    expect(api.serverClockOffset, isNull);
    date = now.subtract(const Duration(hours: 2));
    await api.locations();
    expect(api.serverClockOffset, const Duration(hours: -2));
    // An answer kept by a cache says when it was made, not what time it is.
    date = now;
    age = true;
    await api.locations();
    expect(api.serverClockOffset, const Duration(hours: -2));
    age = false;
    await api.locations();
    expect(api.serverClockOffset, Duration.zero);
  });

  test('a request already sent is answered after a reset', () async {
    final asked = Completer<void>();
    final answer = Completer<void>();
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    server.listen((request) async {
      await request.drain<void>();
      asked.complete();
      await answer.future;
      request.response
        ..headers.contentType = ContentType.json
        ..write(_sessionBody);
      await request.response.close();
    });
    final api = ApiClient(
      baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
      requestTimeout: const Duration(seconds: 5),
    );
    addTearDown(api.close);
    final login = api.login(email: 'synthetic@example.invalid', password: 's');
    await asked.future;
    api.resetConnections();
    answer.complete();
    expect((await login).accessToken, 'synthetic');
  });
}

const _sessionBody =
    '{"access_token":"synthetic","expires_at":"2030-01-01T00:00:00Z"}';

/// Answers every request until [silence] is called, after which the
/// connections open at that moment read without ever replying or closing.
Future<
  ({
    ApiClient api,
    void Function() silence,
    int Function() connections,
    int Function() swallowed,
    Future<void> Function() close,
  })
>
_silencedServer() async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final sockets = <Socket>[];
  final silent = <Socket>{};
  var swallowed = 0;
  server.listen((socket) {
    sockets.add(socket);
    socket.listen((data) {
      if (silent.contains(socket)) {
        swallowed++;
        return;
      }
      if (!latin1.decode(data).contains('"password"')) return;
      socket.write(
        'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n'
        'Content-Length: ${_sessionBody.length}\r\n\r\n$_sessionBody',
      );
    }, onError: (Object _) {});
  });
  final api = ApiClient(
    baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
    requestTimeout: const Duration(seconds: 2),
  );
  return (
    api: api,
    silence: () => silent.addAll(sockets),
    connections: () => sockets.length,
    swallowed: () => swallowed,
    close: () async {
      api.close();
      for (final socket in sockets) {
        socket.destroy();
      }
      await server.close();
    },
  );
}

/// Every connection answers its first request and keeps the connection, then
/// closes it without a reply when a second request arrives on it.
Future<
  ({
    ApiClient api,
    int Function() connections,
    int Function() requests,
    Future<void> Function() close,
  })
>
_closingServer() async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final sockets = <Socket>[];
  var connections = 0;
  var requests = 0;
  server.listen((socket) {
    sockets.add(socket);
    connections++;
    var answered = false;
    final pending = BytesBuilder(copy: false);
    socket.listen((data) {
      pending.add(data);
      final text = latin1.decode(pending.toBytes());
      final end = text.indexOf('\r\n\r\n');
      if (end < 0) return;
      final length = RegExp(
        r'content-length: (\d+)',
        caseSensitive: false,
      ).firstMatch(text.substring(0, end));
      final bodyLength = length == null ? 0 : int.parse(length.group(1)!);
      if (pending.length < end + 4 + bodyLength) return;
      pending.clear();
      requests++;
      if (answered) {
        socket.destroy();
        return;
      }
      answered = true;
      const body = '{"locations":[]}';
      socket.write(
        'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n'
        'Content-Length: ${body.length}\r\n\r\n$body',
      );
    }, onError: (Object _) {});
  });
  final api = ApiClient(
    baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
    requestTimeout: const Duration(seconds: 5),
  );
  return (
    api: api,
    connections: () => connections,
    requests: () => requests,
    close: () async {
      api.close();
      for (final socket in sockets) {
        socket.destroy();
      }
      await server.close();
    },
  );
}

Future<AuthSession> _authenticate(ApiClient api, bool browser) => browser
    ? api.exchangeWindowsBrowserCode(
        code: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        redirectUri: Uri.parse('http://127.0.0.1:49152/auth/callback'),
        codeVerifier: 'synthetic-proof-abcdefghijklmnopqrstuvwxyz01',
      )
    : api.login(email: 'synthetic@example.invalid', password: 'synthetic');

Future<({ApiClient api, Future<void> Function() close})> _sessionServer(
  Object? Function() token,
) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((request) async {
    await request.drain<void>();
    request.response
      ..statusCode = request.uri.path == '/v1/auth/desktop/token' ? 201 : 200
      ..headers.contentType = ContentType.json
      ..write(
        jsonEncode({
          'access_token': token(),
          'expires_at': '2030-01-01T00:00:00Z',
        }),
      );
    await request.response.close();
  });
  final api = ApiClient(baseUri: Uri.parse('http://127.0.0.1:${server.port}'));
  return (
    api: api,
    close: () async {
      api.close();
      await server.close(force: true);
    },
  );
}

enum _FailureStage { headers, body, synchronousSend, asynchronousSend }

class _FailingClient implements HttpClient {
  _FailingClient(this.request);
  final HttpClientRequest request;
  @override
  set connectionTimeout(Duration? value) {}
  @override
  Future<HttpClientRequest> openUrl(String method, Uri url) async => request;
  @override
  void close({bool force = false}) {}
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _FailingRequest implements HttpClientRequest {
  _FailingRequest(this.stage, this.error);
  final _FailureStage stage;
  final Object error;
  bool aborted = false;
  @override
  final headers = _RequestHeaders();
  @override
  set followRedirects(bool value) {
    if (stage == _FailureStage.headers) throw error;
  }

  @override
  void write(Object? value) {
    if (stage == _FailureStage.body) throw error;
  }

  @override
  Future<HttpClientResponse> close() {
    if (stage == _FailureStage.synchronousSend) throw error;
    return Future.error(error);
  }

  @override
  void abort([Object? exception, StackTrace? stackTrace]) => aborted = true;
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _RequestHeaders implements HttpHeaders {
  @override
  set contentType(ContentType? value) {}
  @override
  void set(String name, Object value, {bool preserveHeaderCase = false}) {}
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
