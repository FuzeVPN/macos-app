// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/vpn_notification_policy.dart';

void main() {
  test(
    'AUDIT-R4 a failed voluntary stop is not a new successful connection',
    () {
      final notification = vpnNotificationEventFor(
        previous: VpnStatus.disconnecting,
        current: VpnStatus.connected,
        initialized: true,
        enabled: true,
        intentional: true,
      );
      expect(notification, isNot(VpnNotificationEvent.connected));
    },
  );

  test('notifie uniquement une connexion confirmée', () {
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.connecting,
        current: VpnStatus.connected,
        initialized: true,
        enabled: true,
      ),
      VpnNotificationEvent.connected,
    );
  });

  test('une déconnexion volontaire ne produit aucune notification', () {
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.connected,
        current: VpnStatus.disconnecting,
        initialized: true,
        enabled: true,
      ),
      isNull,
    );
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnecting,
        current: VpnStatus.disconnected,
        initialized: true,
        enabled: true,
      ),
      isNull,
    );
  });

  test('notifie une interruption directe et une erreur importante', () {
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.connected,
        current: VpnStatus.blocked,
        initialized: true,
        enabled: true,
      ),
      VpnNotificationEvent.unexpectedDisconnection,
    );
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.connected,
        current: VpnStatus.disconnected,
        initialized: true,
        enabled: true,
      ),
      VpnNotificationEvent.unexpectedDisconnection,
    );
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.connecting,
        current: VpnStatus.error,
        initialized: true,
        enabled: true,
      ),
      VpnNotificationEvent.importantError,
    );
  });

  test('un arrêt volontaire n’est jamais une interruption inattendue', () {
    for (final current in [VpnStatus.disconnected, VpnStatus.blocked]) {
      expect(
        vpnNotificationEventFor(
          previous: VpnStatus.connected,
          current: current,
          initialized: true,
          enabled: true,
          intentional: true,
        ),
        isNull,
      );
    }
  });

  test('un arrêt volontaire qui échoue et laisse Internet bloqué est notifié', () {
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnecting,
        current: VpnStatus.blocked,
        initialized: true,
        enabled: true,
        intentional: true,
      ),
      VpnNotificationEvent.stopFailedWhileBlocked,
    );
    // A stop that succeeds stays silent.
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnecting,
        current: VpnStatus.disconnected,
        initialized: true,
        enabled: true,
        intentional: true,
      ),
      isNull,
    );
  });

  test('un échec de connexion qui laisse Internet bloqué est notifié', () {
    for (final previous in [VpnStatus.connecting, VpnStatus.preparing]) {
      expect(
        vpnNotificationEventFor(
          previous: previous,
          current: VpnStatus.blocked,
          initialized: true,
          enabled: true,
        ),
        VpnNotificationEvent.failedWhileBlocked,
      );
    }
    // A protection found at startup is not a failed attempt.
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnected,
        current: VpnStatus.blocked,
        initialized: true,
        enabled: true,
      ),
      isNull,
    );
  });

  test('l’icône de notification reflète chaque état', () {
    TrayIconBadge badge(VpnStatus status) => trayIconBadgeFor(
      status: status,
      verificationPending: false,
      initialized: true,
    );
    expect(badge(VpnStatus.connected), TrayIconBadge.protected);
    expect(badge(VpnStatus.connecting), TrayIconBadge.pending);
    expect(badge(VpnStatus.preparing), TrayIconBadge.pending);
    expect(badge(VpnStatus.disconnecting), TrayIconBadge.pending);
    expect(badge(VpnStatus.blocked), TrayIconBadge.blocked);
    expect(badge(VpnStatus.error), TrayIconBadge.alert);
    expect(badge(VpnStatus.disconnected), TrayIconBadge.none);
    expect(
      trayIconBadgeFor(
        status: VpnStatus.connected,
        verificationPending: false,
        initialized: true,
        ofAnotherAccount: true,
      ),
      TrayIconBadge.none,
    );
    expect(
      trayIconBadgeFor(
        status: VpnStatus.connected,
        verificationPending: true,
        initialized: true,
      ),
      TrayIconBadge.pending,
    );
    expect(
      TrayIconBadge.values.map((value) => value.channelValue),
      ['none', 'protected', 'pending', 'blocked', 'alert'],
    );
  });

  test('respecte le démarrage et la préférence utilisateur', () {
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnected,
        current: VpnStatus.connected,
        initialized: false,
        enabled: true,
      ),
      isNull,
    );
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnected,
        current: VpnStatus.connected,
        initialized: true,
        enabled: false,
      ),
      isNull,
    );
  });
}
