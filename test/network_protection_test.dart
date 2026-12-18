// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/openvpn_bridge.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/wireguard_bridge.dart';

import 'support/controller_source.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('transmet les protections choisies au moteur WireGuard', () async {
    const channel = MethodChannel('com.fuzevpn/windows_wireguard');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final bridge = WireGuardBridge()
      ..configureNetworkProtection(
        killSwitch: false,
        dnsProtection: true,
        webRtcProtection: true,
        ipv4Only: true,
      );
    await bridge.connect(
      const DeviceConfiguration(
        deviceId: 'device-1',
        address: '10.10.0.2/24',
        dns: ['10.10.0.1'],
        serverPublicKey: 'public-key-not-displayed',
        endpoint: '198.51.100.10:51820',
        allowedIps: ['0.0.0.0/0', '::/0'],
        addresses: ['10.10.0.2/24', 'fd00::2/128'],
        ipFamilies: dualStackIpFamilies,
      ),
    );

    expect(received?.method, 'connect');
    final arguments = received?.arguments as Map<Object?, Object?>;
    expect(arguments['killSwitch'], isFalse);
    expect(arguments['dnsProtection'], isTrue);
    expect(arguments.containsKey('ipv6Protection'), isFalse);
    expect(arguments['addresses'], ['10.10.0.2/24', 'fd00::2/128']);
    expect(arguments['webRtcProtection'], isTrue);
    expect(arguments['ipv4Only'], isTrue);
  });

  test('prépare WireGuard avec les protections sélectionnées', () async {
    const channel = MethodChannel('com.fuzevpn/windows_wireguard');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final bridge = WireGuardBridge()
      ..configureNetworkProtection(
        killSwitch: true,
        dnsProtection: false,
        webRtcProtection: true,
      );
    await bridge.prepareNetworkProtection();

    expect(received?.method, 'prepareConnection');
    expect(received?.arguments, {
      'killSwitch': true,
      'dnsProtection': false,
      'webRtcProtection': true,
      'ipv4Only': false,
    });
  });

  test('prépare AmneziaWG sans exception de tunnel fractionné', () async {
    const channel = MethodChannel('com.fuzevpn/windows_wireguard');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final bridge = WireGuardBridge()
      ..configureNetworkProtection(
        killSwitch: false,
        dnsProtection: true,
        webRtcProtection: false,
        ipv4Only: true,
      )
      ..configureSplitTunnel(
        SplitTunnelSettings.disabled.copyWith(
          enabled: true,
          allowLocalNetwork: true,
        ),
      );
    await bridge.prepareAmneziaWgConnection();

    expect(received?.method, 'prepareAmneziaWgConnection');
    expect(received?.arguments, {
      'killSwitch': false,
      'dnsProtection': true,
      'webRtcProtection': false,
      'ipv4Only': true,
    });
  });

  test('demande une recréation WireGuard atomique au moteur natif', () async {
    const channel = MethodChannel('com.fuzevpn/windows_wireguard');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    await WireGuardBridge().recreateIdentityForAccount('account-1');

    expect(received?.method, 'recreateIdentityForAccount');
    expect(received?.arguments, {'accountId': 'account-1'});
  });

  test('transmet les protections choisies au moteur OpenVPN', () async {
    const channel = MethodChannel('com.fuzevpn/windows_openvpn');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final bridge = OpenVpnBridge()
      ..configureNetworkProtection(
        killSwitch: true,
        dnsProtection: false,
        webRtcProtection: false,
        ipv4Only: true,
      );
    await bridge.importAndConnect(
      OpenVpnActivation(
        deviceId: 'device-1',
        protocol: 'openvpn',
        certificatePem: 'certificate-not-displayed',
        caCertificatePem: 'ca-not-displayed',
        tlsCryptV2ClientKey: 'tls-key-not-displayed',
        endpoint: '198.51.100.10',
        dns: const ['10.10.0.1'],
        address: '10.10.0.2/24',
        serverName: 'frankfurt-01.openvpn.fuzevpn.internal',
        remoteCertTlsServer: true,
        ciphers: const ['AES-256-GCM'],
        notAfter: DateTime.utc(2099),
        addresses: const ['10.10.0.2/24', 'fd00::2/128'],
        allowedIps: const ['0.0.0.0/0', '::/0'],
        ipFamilies: dualStackIpFamilies,
      ),
    );

    expect(received?.method, 'importAndConnect');
    final arguments = received?.arguments as Map<Object?, Object?>;
    expect(arguments['killSwitch'], isTrue);
    expect(arguments['dnsProtection'], isFalse);
    expect(arguments.containsKey('ipv6Protection'), isFalse);
    expect(arguments['ipv6Enabled'], isTrue);
    expect(arguments['addresses'], ['10.10.0.2/24', 'fd00::2/128']);
    expect(arguments['webRtcProtection'], isFalse);
    expect(arguments['ipv4Only'], isTrue);
  });

  test('prépare OpenVPN avec les protections sélectionnées', () async {
    const channel = MethodChannel('com.fuzevpn/windows_openvpn');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final bridge = OpenVpnBridge()
      ..configureNetworkProtection(
        killSwitch: true,
        dnsProtection: true,
        webRtcProtection: false,
      );
    await bridge.prepareNetworkProtection();

    expect(received?.method, 'prepareConnection');
    expect(received?.arguments, {
      'killSwitch': true,
      'dnsProtection': true,
      'webRtcProtection': false,
      'ipv4Only': false,
    });
  });

  test('transmet le mode IPv4 à la reconnexion native', () async {
    const wireGuardChannel = MethodChannel('com.fuzevpn/windows_wireguard');
    const openVpnChannel = MethodChannel('com.fuzevpn/windows_openvpn');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final received = <MethodCall>[];
    for (final channel in [wireGuardChannel, openVpnChannel]) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        received.add(call);
        return true;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    }

    final wireGuard = WireGuardBridge()
      ..configureNetworkProtection(
        killSwitch: false,
        dnsProtection: true,
        webRtcProtection: true,
        ipv4Only: true,
      );
    expect(await wireGuard.reconnect(), isTrue);
    expect(await OpenVpnBridge().reconnect(), isTrue);

    expect(received.map((call) => call.method), ['reconnect', 'reconnect']);
    expect(received.map((call) => call.arguments), [
      {'ipv4Only': true},
      {'ipv4Only': false},
    ]);
  });

  test('mémorise ensemble les quatre préférences de sécurité', () async {
    final store = _ProtectionStore();
    final controller = AppController(store: store);

    await controller.setKillSwitch(false);
    await controller.setDnsProtection(false);
    await controller.setWebRtcProtection(false);
    await controller.setAutomaticReconnect(false);

    expect(store.killSwitchValue, isFalse);
    expect(store.dnsProtectionValue, isFalse);
    expect(store.webRtcProtectionValue, isFalse);
    expect(store.automaticReconnectValue, isFalse);
  });

  test('migre le stockage v2 sans conserver la préférence IPv6', () async {
    const channel = MethodChannel('com.fuzevpn/windows_secure_store');
    String? committedValue;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          if (call.method == 'read' &&
              (call.arguments as Map)['key'] == 'security_settings') {
            return 'v2|0|1|0|0|1';
          }
          if (call.method == 'write' &&
              (call.arguments as Map)['key'] == 'security_settings') {
            committedValue = (call.arguments as Map)['value'] as String;
          }
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final settings = await SecureStore().securitySettings();

    expect(settings.killSwitch, isFalse);
    expect(settings.dnsProtection, isTrue);
    expect(settings.webRtcProtection, isFalse);
    expect(settings.automaticReconnect, isTrue);
    expect(committedValue, 'v3|0|1|0|1');
  });

  test('migre le stockage v1 en activant la protection WebRTC', () async {
    const channel = MethodChannel('com.fuzevpn/windows_secure_store');
    String? committedValue;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          final key = (call.arguments as Map)['key'];
          if (call.method == 'read' && key == 'security_settings') {
            return 'v1|0|1|0|1';
          }
          if (call.method == 'write' && key == 'security_settings') {
            committedValue = (call.arguments as Map)['value'] as String;
          }
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final settings = await SecureStore().securitySettings();

    expect(settings.killSwitch, isFalse);
    expect(settings.dnsProtection, isTrue);
    expect(settings.webRtcProtection, isTrue);
    expect(settings.automaticReconnect, isTrue);
    expect(committedValue, 'v3|0|1|1|1');
  });

  test('migre les anciennes préférences vers une écriture unique', () async {
    const channel = MethodChannel('com.fuzevpn/windows_secure_store');
    String? committedValue;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          final key = (call.arguments as Map)['key'];
          if (call.method == 'read') {
            return switch (key) {
              'kill_switch' => 'false',
              'dns_protection' => 'true',
              'ipv6_protection' => 'false',
              'automatic_reconnect' => 'true',
              _ => null,
            };
          }
          if (call.method == 'write' && key == 'security_settings') {
            committedValue = (call.arguments as Map)['value'] as String;
          }
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final settings = await SecureStore().securitySettings();

    expect(settings.webRtcProtection, isTrue);
    expect(settings.toStorageValue(), 'v3|0|1|1|1');
    expect(committedValue, 'v3|0|1|1|1');
  });

  test('rétablit la valeur précédente si la persistance échoue', () async {
    final controller = AppController(store: _FailingProtectionStore());

    await controller.setKillSwitch(false);

    expect(controller.killSwitchEnabled, isTrue);
    expect(controller.securitySettingsError, isNotNull);
  });

  test(
    'sérialise les changements rapides sans perdre une préférence',
    () async {
      final store = _ProtectionStore();
      final controller = AppController(store: store);

      await Future.wait([
        controller.setKillSwitch(false),
        controller.setDnsProtection(false),
        controller.setWebRtcProtection(false),
        controller.setAutomaticReconnect(false),
      ]);

      expect(store.savedValues.last, 'v3|0|0|0|0');
    },
  );

  // DNS filtering is exercised by the native filter-capture regression,
  // including ordinary application port-53 traffic during preparation.

  test('un résultat Flutter obsolète ne déclenche pas de déconnexion', () {
    final controller = controllerLibrarySource();

    expect(controller, isNot(contains('_safe<void>(_wireguard.disconnect())')));
    expect(controller, isNot(contains('_safe<void>(_openVpn.disconnect())')));
  });
}

class _ProtectionStore extends SecureStore {
  String? removedDeviceAccountValue;
  @override
  Future<String?> removedDeviceAccount() async => removedDeviceAccountValue;
  @override
  Future<void> saveRemovedDeviceAccount(String value) async {
    removedDeviceAccountValue = value;
  }

  @override
  Future<void> clearRemovedDeviceAccount() async {
    removedDeviceAccountValue = null;
  }

  // Like every store call the controller makes, the renewal marker stays
  // in this fake: an unmocked channel would never answer in a widget test.
  @override
  Future<String?> openVpnRenewalDeviceId() async => null;
  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {}
  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {}
  @override
  Future<String?> openVpnRenewalCsrSha256() async => null;
  bool? killSwitchValue;
  bool? dnsProtectionValue;
  bool? webRtcProtectionValue;
  bool? automaticReconnectValue;
  final List<String> savedValues = [];

  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async {
    killSwitchValue = value.killSwitch;
    dnsProtectionValue = value.dnsProtection;
    webRtcProtectionValue = value.webRtcProtection;
    automaticReconnectValue = value.automaticReconnect;
    savedValues.add(value.toStorageValue());
  }

  @override
  Future<void> saveKillSwitch(bool value) async => killSwitchValue = value;

  @override
  Future<void> saveDnsProtection(bool value) async =>
      dnsProtectionValue = value;

  @override
  Future<void> saveAutomaticReconnect(bool value) async =>
      automaticReconnectValue = value;
}

class _FailingProtectionStore extends SecureStore {
  String? removedDeviceAccountValue;
  @override
  Future<String?> removedDeviceAccount() async => removedDeviceAccountValue;
  @override
  Future<void> saveRemovedDeviceAccount(String value) async {
    removedDeviceAccountValue = value;
  }

  @override
  Future<void> clearRemovedDeviceAccount() async {
    removedDeviceAccountValue = null;
  }

  // Like every store call the controller makes, the renewal marker stays
  // in this fake: an unmocked channel would never answer in a widget test.
  @override
  Future<String?> openVpnRenewalDeviceId() async => null;
  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {}
  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {}
  @override
  Future<String?> openVpnRenewalCsrSha256() async => null;
  @override
  Future<void> saveSecuritySettings(SecuritySettings value) =>
      Future.error(StateError('storage unavailable'));
}
