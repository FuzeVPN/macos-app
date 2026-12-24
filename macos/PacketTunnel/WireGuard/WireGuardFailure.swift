// SPDX-License-Identifier: MPL-2.0
//
// Connect failures of the WireGuard family and their public codes, port of
// the Windows TunnelFailure, PublicFailure, AmneziaWgFailureStage and
// ReportConnectFailure. The French messages are those of Windows, except
// the two that named the operating system.

import Foundation

enum WireGuardFailure: Error, Equatable {
    case none
    case runtimeUnavailable
    case keyUnavailable
    case storageFailure
    case permissionDenied
    case invalidConfiguration
    case awgConfiguration
    case awgAdapterCreate
    case awgAdapterPending
    case awgAdapterConfig
    case awgOuterRoute
    case serviceFailure
    /// The filter of the split-tunnel domains could not be opened.
    case splitDomainsFailure
    /// `setTunnelNetworkSettings` failed; carries the NSError code.
    case networkProtectionFailure(osError: Int)
    case awgProbe
    case awgCounters
    case handshakeFailure
    case stealthTransportFailure
    case endpointResolutionFailure
    case ipv4Unavailable
    case tunnelActive
    case connectionCancelled

    /// Stage detail for an AmneziaWG connect (AmneziaWgFailureStage).
    var amneziaWgStage: String? {
        switch self {
        case .awgConfiguration: return "profile_create"
        case .awgAdapterCreate: return "adapter_create"
        case .awgAdapterPending: return "adapter_pending"
        case .awgAdapterConfig: return "addresses_apply"
        case .awgOuterRoute: return "routes_apply"
        case .serviceFailure: return "tunnel_start"
        case .handshakeFailure: return "handshake"
        case .awgProbe: return "network_check"
        case .awgCounters: return "postconditions"
        default: return nil
        }
    }

    /// Public code and message (PublicFailure).
    var publicFailure: (code: String, message: String) {
        switch self {
        case .runtimeUnavailable:
            return ("runtime_unavailable",
                    "L’installation de FuzeVPN est incomplète. Réinstallez l’application.")
        case .keyUnavailable:
            return ("key_unavailable",
                    "L’identité sécurisée de cet appareil ne peut pas être utilisée.")
        case .storageFailure:
            return ("storage_failure",
                    "FuzeVPN ne peut pas préparer la configuration sécurisée.")
        case .permissionDenied:
            return ("permission_denied",
                    "macOS doit autoriser FuzeVPN à configurer le tunnel VPN.")
        case .awgConfiguration, .invalidConfiguration:
            return ("invalid_configuration",
                    "La configuration reçue du service VPN est invalide.")
        case .awgAdapterCreate, .awgAdapterPending, .awgAdapterConfig, .awgOuterRoute, .serviceFailure,
             .splitDomainsFailure, .none:
            return ("tunnel_failure",
                    "Le tunnel VPN n’a pas pu être démarré.")
        case .networkProtectionFailure:
            return ("network_protection_failed",
                    "macOS n’a pas pu activer la protection contre les fuites réseau.")
        case .awgProbe, .awgCounters, .handshakeFailure:
            return ("tunnel_handshake_timeout",
                    "Le serveur VPN n’a pas confirmé la connexion sécurisée.")
        case .stealthTransportFailure:
            return ("stealth_transport_failed", "La connexion en mode furtif a échoué.")
        case .endpointResolutionFailure:
            return ("endpoint_resolution_failed",
                    "Le nom du serveur WireGuard n’a pas pu être résolu. Réessayez lorsque le réseau est disponible.")
        case .ipv4Unavailable:
            return ("wireguard_ipv4_unavailable",
                    "Le serveur WireGuard nécessite IPv6 pour la connexion ou le DNS. Choisissez un autre serveur ou autorisez IPv6.")
        case .tunnelActive:
            return ("tunnel_active", "Déconnectez le VPN avant de changer de compte.")
        case .connectionCancelled:
            return ("connection_cancelled", "La connexion VPN a été annulée.")
        }
    }

    /// The error replied to Dart (ReportConnectFailure).
    func error(amneziaWg: Bool = false) -> TunnelError {
        let (code, message) = publicFailure
        if amneziaWg, let stage = amneziaWgStage {
            return TunnelError(code, message: message, details: ["stage": .string(stage)])
        }
        if case .networkProtectionFailure(let osError) = self {
            return TunnelError(code, message: message, details: [
                "stage": .string("network_settings"),
                "os_error": .int(Int64(osError)),
            ])
        }
        if case .splitDomainsFailure = self {
            return TunnelError(code, message: message, details: ["stage": .string("split_domains")])
        }
        return TunnelError(code, message: message)
    }
}
