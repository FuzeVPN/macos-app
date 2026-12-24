// SPDX-License-Identifier: MPL-2.0

/// User-facing (French source, catalogued) messages for the stable error
/// codes the native runners return on the WireGuard and OpenVPN channels.
///
/// The Windows codes come from `windows/runner` (wireguard_tunnel.cpp
/// PublicFailure, openvpn_core_module.cpp failures, privileged_broker.cpp
/// forwarding), the macOS ones from `macos/Runner/VPN` and the network
/// extension. Both are listed per channel in
/// test/fixtures/native_channel_contract.json, which
/// test/native_channel_contract_test.dart checks.
library;

import 'platform_features.dart';

/// The user interrupted the native connect or dismissed Windows elevation.
const connectionCancelledCode = 'connection_cancelled';

/// Native code of an identity change refused because a tunnel or a
/// protection of the current identity is still active.
const tunnelActiveCode = 'tunnel_active';

/// Shown in place of a failure when a cancelled connect leaves nothing
/// running; a retained kill switch uses [connectionCancelledBlockedMessage].
const connectionCancelledMessage = 'La connexion VPN a été annulée.';
const connectionCancelledBlockedMessage =
    'La connexion VPN a été annulée. Le kill switch bloque toujours le trafic réseau.';

const otherSessionMessage =
    'Le VPN est utilisé par une autre session Windows. Fermez-le depuis cette session pour continuer.';

/// The same on macOS, where the session may be disconnected from here.
const otherAccountSessionMessage =
    'Le VPN a été connecté depuis un autre compte de ce Mac, avec les réglages de ce compte.';

/// macOS: nothing runs, but the rule of the kill switch is still on (see
/// `AppController.restartsOnDemand`).
const restartsOnDemandMessage =
    'macOS peut relancer le VPN de lui-même, avec les réglages de la dernière connexion.';

/// See `AppController.reconnectsByItself`.
const reconnectsByItselfMessage =
    'FuzeVPN va réessayer de se connecter de lui-même. Pour rester sans VPN, déconnectez-le.';

/// macOS: see `AppController.vpnConfigurationRequested`.
const vpnConfigurationRequestMessage =
    'macOS vous demande d’autoriser la configuration VPN de FuzeVPN. Répondez à cette demande pour continuer.';
String get runtimeOwnedByAnotherUserMessage =>
    PlatformFeatures.sharedVpnConfiguration
    ? otherAccountSessionMessage
    : otherSessionMessage;
const localIdentityUnavailableMessage =
    'L’identité VPN enregistrée sur ce PC est illisible. Créez-en une nouvelle pour cet appareil uniquement.';

/// Included IPv6 ranges on a location without IPv6: the service blocks
/// them outside the tunnel instead of letting them out in clear (M9).
const splitTunnelRangesUnroutedMessage =
    'Ce serveur ne transporte pas l’IPv6 : les plages IPv6 de la liste restent bloquées tant que le VPN est connecté.';

const _installationRequiredMessage =
    'Installez FuzeVPN dans un dossier protégé pour activer le VPN.';
const _storageErrorMessage =
    'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
const _brokerUnavailableMessage =
    'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN.';
const _windowsComponentUnavailableMessage =
    'Le composant Windows de FuzeVPN n’est pas disponible. Réessayez.';
const _runtimeDetectionFailedMessage =
    'Windows n’a pas permis de vérifier l’installation de FuzeVPN.';

/// macOS: the application does not run from the Applications folder, where
/// alone macOS accepts its network extension.
const applicationLocationRequiredCode = 'application_location_required';

/// macOS network extension lifecycle (system extension approval and
/// activation, application location, VPN configuration consent).
// The pane moved in macOS 15: both places are named.
const extensionApprovalRequiredMessage =
    'Autorisez l’extension réseau FuzeVPN dans Réglages Système, puis réessayez. Depuis macOS 15 : Général > Ouverture et extensions. macOS 13 et 14 : Confidentialité et sécurité.';
const extensionInstallFailedMessage =
    'L’installation de l’extension réseau FuzeVPN a échoué. Réinstallez FuzeVPN puis réessayez.';
const extensionBlockedByPolicyMessage =
    'La configuration de ce Mac interdit l’extension réseau FuzeVPN. Contactez l’administrateur du Mac.';
const extensionRestartRequiredMessage =
    'Redémarrez votre Mac pour terminer l’installation de l’extension réseau FuzeVPN, puis reconnectez-vous.';
// Quit first: opened while this one runs, the other copy hands over to it.
const applicationLocationRequiredMessage =
    'Quittez FuzeVPN, copiez-le dans le dossier Applications, puis ouvrez cette copie.';
const vpnPermissionDeniedMessage =
    'Autorisez FuzeVPN à ajouter une configuration VPN lorsque macOS le demande, puis réessayez.';

const _protectionUnconfirmedMessage =
    'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';

/// The fallback for a code no mapping names: never shown for a code listed
/// in the channel contract (test/native_channel_contract_test.dart).
const wireGuardUnidentifiedErrorMessage =
    'Une erreur WireGuard non identifiée est survenue. Consultez le journal de diagnostic local.';
const openVpnUnidentifiedErrorMessage =
    'Une erreur OpenVPN non identifiée est survenue. Consultez le journal de diagnostic local.';

/// macOS: what is left to do before the network extension can run, from the
/// [code] of its activation or of a connection it refused, or null.
String? networkExtensionNotice(String? code) => switch (code) {
  'extension_approval_required' ||
  'extension_restart_required' ||
  'extension_install_failed' ||
  'extension_blocked_by_policy' ||
  applicationLocationRequiredCode => sharedRuntimeErrorMessage(code!),
  _ => null,
};

/// Codes both channels share: the runtime and the privileged broker that
/// forwards every command, whatever the protocol.
String? sharedRuntimeErrorMessage(String code) => switch (code) {
  connectionCancelledCode => connectionCancelledMessage,
  tunnelActiveCode => _protectionUnconfirmedMessage,
  'split_tunnel_ranges_unrouted' => splitTunnelRangesUnroutedMessage,
  'installation_required' => _installationRequiredMessage,
  'runtime_owned_by_another_user' => runtimeOwnedByAnotherUserMessage,
  'storage_error' => _storageErrorMessage,
  'broker_unavailable' => _brokerUnavailableMessage,
  'runtime_detection_failed' => _runtimeDetectionFailedMessage,
  'runtime_unavailable' ||
  'runtime_status_unavailable' ||
  'broker_busy' ||
  'maintenance_in_progress' ||
  'service_configuration_mismatch' ||
  'service_install_failed' => _windowsComponentUnavailableMessage,
  'extension_approval_required' => extensionApprovalRequiredMessage,
  'extension_restart_required' => extensionRestartRequiredMessage,
  'extension_install_failed' => extensionInstallFailedMessage,
  'extension_blocked_by_policy' => extensionBlockedByPolicyMessage,
  applicationLocationRequiredCode => applicationLocationRequiredMessage,
  'vpn_permission_denied' => vpnPermissionDeniedMessage,
  _ => null,
};

String wireGuardPlatformErrorMessage(String code) =>
    sharedRuntimeErrorMessage(code) ??
    switch (code) {
      'key_unavailable' => localIdentityUnavailableMessage,
      'storage_failure' =>
        'Windows n’a pas pu ouvrir le stockage protégé de WireGuard.',
      'permission_denied' =>
        'Windows n’a pas autorisé l’opération WireGuard demandée.',
      'broker_write_failed' =>
        'La commande WireGuard n’a pas pu être transmise au service VPN local.',
      'broker_response_timeout' => 'Le service WireGuard local n’a pas confirmé l’opération dans le délai prévu.',
      'broker_protocol_error' =>
        'La réponse du service WireGuard local était invalide.',
      'invalid_configuration' =>
        'La configuration WireGuard reçue de l’API est invalide.',
      'endpoint_resolution_failed' => 'Le nom du serveur WireGuard n’a pas pu être résolu. Réessayez lorsque le réseau est disponible.',
      'wireguard_ipv4_unavailable' =>
        'WireGuard : serveur ou DNS IPv4 indisponible.',
      'network_protection_failed' => 'Windows n’a pas pu préparer ou finaliser la protection réseau WireGuard.',
      'tunnel_handshake_timeout' =>
        'Le serveur WireGuard n’a pas confirmé la connexion sécurisée.',
      'tunnel_failure' || 'wireguard_start_failed' =>
        'Le service de tunnel WireGuard n’a pas atteint l’état actif.',
      _ => wireGuardUnidentifiedErrorMessage,
    };

String openVpnPlatformErrorMessage(String code) =>
    sharedRuntimeErrorMessage(code) ??
    switch (code) {
      'openvpn_dns_configuration_failed' =>
        'Windows n’a pas pu configurer le DNS du tunnel OpenVPN.',
      'openvpn_network_configuration_failed' => 'Windows n’a pas pu finaliser la configuration réseau du tunnel OpenVPN.',
      'openvpn_cleanup_failed' => 'Le nettoyage du tunnel OpenVPN n’a pas pu être confirmé. Réessayez la déconnexion.',
      'openvpn_stop_timeout' => 'L’arrêt du tunnel OpenVPN n’a pas pu être confirmé. La protection reste active. Réessayez la déconnexion.',
      'openvpn_driver_restart_required' => 'La mise à niveau du pilote OpenVPN nécessite un redémarrage de Windows. Redémarrez lorsque vous serez prêt.',
      'openvpn_dco_profile_incompatible' when PlatformFeatures.networkDriver =>
        'Le profil reçu n’est pas compatible avec OpenVPN DCO.',
      'openvpn_profile_rejected' ||
      'invalid_configuration' ||
      'openvpn_dco_profile_incompatible' =>
        'Le profil OpenVPN reçu est invalide sur cet ordinateur.',
      'openvpn_certificate_validation_failed' =>
        'Le certificat du serveur OpenVPN n’a pas pu être vérifié.',
      // Both concern this device's certificate, never the server's: no
      // renewal has been tried yet, and the next attempt, which this message
      // asks for, renews it.
      'openvpn_certificate_expired' || 'openvpn_client_certificate_rejected' => 'Le certificat VPN n’est pas confirmé. Réessayez la connexion VPN, puis contactez l’assistance si le problème persiste.',
      'openvpn_tls_handshake_failed' =>
        'La négociation sécurisée avec le serveur OpenVPN a échoué.',
      // The server's own decisions, inside the secure session.
      'openvpn_auth_failed' =>
        'Le serveur OpenVPN a refusé la connexion de cet appareil.',
      'openvpn_client_halted' => 'Le serveur OpenVPN a interrompu la connexion. Réessayez dans quelques instants.',
      'openvpn_no_server_response' =>
        'Le transport OpenVPN a démarré, mais le serveur n’a pas répondu.',
      'openvpn_dco_peer_failed' => 'L’adaptateur DCO est ouvert, mais le serveur n’a pas pu être configuré dans le pilote.',
      'openvpn_core_stalled' =>
        'OpenVPN Core s’est arrêté avant l’ouverture de la connexion réseau.',
      'openvpn_connection_timeout' =>
        'Le serveur OpenVPN n’a pas répondu à temps.',
      'openvpn_adapter_failed' when PlatformFeatures.networkDriver =>
        'L’adaptateur OpenVPN DCO n’a pas pu être utilisé.',
      'openvpn_adapter_failed' =>
        'L’interface réseau du tunnel OpenVPN n’a pas pu être ouverte.',
      'openvpn_client_config_failed' =>
        'OpenVPN Core a refusé la configuration du client.',
      'openvpn_profile_crypto_failed' =>
        'Le matériel de protection du profil OpenVPN est invalide.',
      'openvpn_local_identity_mismatch' => 'Le certificat OpenVPN ne correspond pas à l’identité locale de cet appareil.',
      'openvpn_transport_failed' =>
        'OpenVPN n’a pas pu préparer le transport UDP sur cet ordinateur.',
      'openvpn_local_identity_failed' =>
        'L’identité OpenVPN locale n’a pas pu être lue.',
      'openvpn_signer_unavailable' =>
        'Le composant OpenVPN sécurisé n’est pas disponible.',
      // A worker failure with no more specific Core event.
      'openvpn_connection_failed' =>
        'Le tunnel OpenVPN n’a pas pu être démarré.',
      'network_protection_failed' => 'Windows n’a pas pu préparer ou finaliser la protection réseau OpenVPN.',
      'permission_denied' =>
        'Windows n’a pas autorisé l’opération OpenVPN demandée.',
      'broker_write_failed' =>
        'La commande OpenVPN n’a pas pu être transmise au service VPN local.',
      'broker_response_timeout' => 'Le service OpenVPN local n’a pas confirmé l’opération dans le délai prévu.',
      'broker_protocol_error' =>
        'La réponse du service OpenVPN local était invalide.',
      _ => openVpnUnidentifiedErrorMessage,
    };
