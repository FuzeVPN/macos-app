// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'app_controller.dart';
import 'app_theme.dart';
import 'core/models.dart';
import 'core/native_tunnel_errors.dart';
import 'core/platform_features.dart';
import 'core/window_bridge.dart';
import 'l10n/app_localizations.dart';

final _pendingExitDialogs = <AppController, Completer<void>>{};

/// Ends with the Quit dialog of [controller], or null when none is open.
Future<void>? pendingAppExit(AppController controller) =>
    _pendingExitDialogs[controller]?.future;

enum _ExitDecision {
  quit,

  /// macOS: Quit pressed again while a Disconnect runs. The window goes at
  /// once and the process ends with the Disconnect.
  quitAfterDisconnect,
}

/// Shared by the account panel, the sign-in dialog, the Windows
/// notification-area menu and a close request that no notification-area icon
/// can absorb.
///
/// Quitting is never refused. In an installed copy, it closes the interface
/// only: the Windows service keeps the tunnel, the kill switch and an
/// operation it already received, and the dialog offers Disconnect beside it
/// while something is engaged. In a portable copy, Quit first performs the
/// explicit stop, which is what releases the protections, and closes once
/// that stop is confirmed; pressing Quit again closes at once.
///
/// On macOS the network extension keeps a healthy tunnel, but the interface
/// itself carries a Disconnect to its end: Quit waits for one in progress,
/// and pressing it again hides the window while the process finishes it.
Future<void> requestAppExit(
  BuildContext context,
  AppController controller,
) async {
  if (_pendingExitDialogs.containsKey(controller)) return;
  final ended = _pendingExitDialogs[controller] = Completer<void>();
  // Normally loaded by the startup update check, which may have failed.
  unawaited(controller.updates.ensureInstallationMode());
  try {
    final decision = await showDialog<_ExitDecision>(
      context: context,
      builder: (dialogContext) => _ExitDialog(controller: controller),
    );
    if (decision == null) return;
    const window = WindowBridge();
    try {
      if (decision == _ExitDecision.quitAfterDisconnect) {
        // The native side bounds this wait and ends the process by itself.
        await window.quitAfterDisconnect();
        await _disconnectEnded(controller);
      }
      await window.quit();
    } on PlatformException {
      if (!context.mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            context.tr('Impossible de quitter FuzeVPN. Réessayez.'),
          ),
        ),
      );
    }
  } finally {
    _pendingExitDialogs.remove(controller);
    ended.complete();
  }
}

// An explicit stop runs, whatever started it, or another flow (sign-out,
// update, device removal) is stopping the VPN.
bool _isStopping(AppController controller) =>
    controller.isStoppingVpn ||
    (controller.vpnStatus == VpnStatus.disconnecting &&
        !controller.canCancelConnection);

Future<void> _disconnectEnded(AppController controller) async {
  // The stop may already have ended while the window was hiding. A fresh
  // Disconnect could release the session that replaced it on another desktop.
  if (!_isStopping(controller)) return;
  final ended = Completer<void>();
  void listener() {
    if (!_isStopping(controller) && !ended.isCompleted) ended.complete();
  }

  controller.addListener(listener);
  await ended.future;
  controller.removeListener(listener);
}

/// Only an explicit Quit completes this dialog with an [_ExitDecision].
class _ExitDialog extends StatefulWidget {
  const _ExitDialog({required this.controller});

  final AppController controller;

  @override
  State<_ExitDialog> createState() => _ExitDialogState();
}

class _ExitDialogState extends State<_ExitDialog> {
  // A stop requested from this dialog has not settled yet.
  bool _stopRequested = false;
  // Quit is waiting for a confirmed stop. Portable starts that stop here,
  // while macOS only observes one already in progress.
  bool _quitWhenStopped = false;
  // The last stop requested from this dialog left a tunnel, a protection or
  // an unknown state behind.
  bool _stopFailed = false;
  VoidCallback? _settleListener;
  Completer<void>? _settled;

  AppController get _controller => widget.controller;

  bool get _stopping => _isStopping(_controller);

  bool get _idle =>
      _controller.vpnStatus == VpnStatus.disconnected &&
      !_controller.requiresExplicitDisconnect &&
      !_controller.restartsOnDemand &&
      _controller.killSwitchReleaseNotice == null &&
      !_controller.runtimeVerificationPending;

  @override
  void dispose() {
    _releaseSettleListener();
    super.dispose();
  }

  void _releaseSettleListener() {
    final listener = _settleListener;
    if (listener != null) _controller.removeListener(listener);
    _settleListener = null;
    final settled = _settled;
    if (settled != null && !settled.isCompleted) settled.complete();
    _settled = null;
  }

  // A stop this dialog could only join (a sign-out or a device removal
  // performs its own) may outlast the request it answered.
  Future<void> _stopSettled() {
    if (!_stopping) return Future<void>.value();
    final waiting = _settled;
    if (waiting != null) return waiting.future;
    final settled = Completer<void>();
    void listener() {
      if (!_stopping) _releaseSettleListener();
    }

    _settled = settled;
    _settleListener = listener;
    _controller.addListener(listener);
    return settled.future;
  }

  /// Returns whether the disconnected state was confirmed.
  Future<bool> _stop({bool request = true}) async {
    setState(() {
      _stopRequested = true;
      _stopFailed = false;
    });
    if (request) {
      try {
        await _controller.disconnectVpn();
      } catch (_) {
        // The controller's state tells the outcome.
      }
    }
    if (!mounted) return false;
    await _stopSettled();
    if (!mounted) return false;
    final confirmed = _idle;
    setState(() {
      _stopRequested = false;
      _stopFailed = !confirmed;
    });
    return confirmed;
  }

  Future<void> _stopThenQuit() async {
    setState(() => _quitWhenStopped = true);
    // On macOS Quit only waits for an existing stop, even if its answer
    // arrived between the button press and release.
    final confirmed = await _stop(
      request: !PlatformFeatures.interfaceDrivesDisconnect,
    );
    // Dismissed meanwhile: the stop still completes, the application stays.
    if (!mounted) return;
    setState(() => _quitWhenStopped = false);
    if (confirmed) _confirmQuit();
  }

  void _confirmQuit() {
    // Another dialog can open during the portable stop. Finish only our
    // own route, and ignore an answer after Cancel, even during its fade.
    final route = ModalRoute.of<_ExitDecision>(context);
    if (route == null || !route.isActive) return;
    final navigator = Navigator.of(context);
    final decision = PlatformFeatures.interfaceDrivesDisconnect && _stopping
        ? _ExitDecision.quitAfterDisconnect
        : _ExitDecision.quit;
    if (route.isCurrent) {
      navigator.pop(decision);
    } else {
      navigator.removeRoute(route, decision);
    }
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: Listenable.merge([_controller, _controller.updates]),
    builder: (context, _) {
      final theme = Theme.of(context);
      final controller = _controller;
      // Anything not known to be installed (portable, unknown or unreadable)
      // is treated as portable: quitting it without the stop would leave the
      // kill switch with nothing to release it.
      // macOS is always installed: the network extension keeps the tunnel.
      final portable =
          PlatformFeatures.portableDistribution &&
          !controller.updates.canUseInstaller;
      final stopping = _stopping;
      // macOS: a Disconnect in progress ends with this process unless Quit
      // waits for it.
      final drivesDisconnect =
          !portable && PlatformFeatures.interfaceDrivesDisconnect;
      final unconfirmed =
          controller.runtimeVerificationPending ||
          (drivesDisconnect &&
              controller.vpnStatus == VpnStatus.error &&
              controller.requiresExplicitDisconnect);
      final armed = drivesDisconnect && controller.restartsOnDemand;
      // Something a Disconnect would stop or release right now. A healthy
      // tunnel counts only in a portable copy, whose Quit stops it, and there
      // even while another operation briefly holds the stop back:
      // disconnectVpn() waits for it.
      final engaged = portable
          ? controller.canCancelConnection ||
                controller.requiresExplicitDisconnect ||
                controller.retainsBlockingProtection ||
                controller.runtimeVerificationPending
          : controller.canDisconnectVpn &&
                (controller.canCancelConnection ||
                    controller.retainsBlockingProtection ||
                    unconfirmed ||
                    armed);
      // Busy with something a stop cannot interrupt.
      final otherBusy =
          controller.isConnectionBusy &&
          !controller.canCancelConnection &&
          !stopping;
      final releaseNotice = controller.killSwitchReleaseNotice;
      final failed =
          !stopping && (releaseNotice != null || (_stopFailed && !_idle));
      final String message;
      if (stopping) {
        message = 'Nous arrêtons le tunnel VPN en toute sécurité.';
      } else if (failed) {
        message = releaseNotice ?? controller.errorMessage ?? 'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';
      } else if (otherBusy) {
        message = 'Veuillez patienter pendant l’opération VPN en cours.';
      } else if (portable) {
        message = 'FuzeVPN va se fermer. En version portable, le VPN sera arrêté et ses protections seront retirées si le nettoyage réussit.';
      } else if (PlatformFeatures.networkExtension) {
        message = 'FuzeVPN va se fermer. Le VPN peut rester actif grâce à l’extension réseau.';
      } else {
        message = 'FuzeVPN va se fermer. Le VPN peut rester actif si le service Windows est installé.';
      }
      // macOS: the extension keeps the kill switch of a connection that runs
      // or failed, and resumes nothing by itself before a first success.
      // Nothing blocks yet while macOS asks to add the VPN configuration.
      final leavesKillSwitch =
          drivesDisconnect &&
          controller.killSwitchEnabled &&
          controller.vpnStatus != VpnStatus.connected &&
          (controller.requiresExplicitDisconnect ||
              (controller.canCancelConnection &&
                  !controller.vpnConfigurationRequested));
      // The stop can release an IPv6-only block, a silent OpenVPN session
      // or an unverified policy. None proves the kill switch blocks all
      // traffic. Windows does not report the effective split exceptions.
      final showProtection =
          !portable &&
          engaged &&
          !stopping &&
          !failed &&
          !otherBusy &&
          // The last native state predates the attempt that runs.
          !(leavesKillSwitch && controller.canCancelConnection) &&
          (controller.retainsBlockingProtection || unconfirmed || armed);
      String protectionStatus() {
        if (armed && !unconfirmed) return restartsOnDemandMessage;
        if (!controller.runtimeVerificationPending &&
            controller.confirmedBlockingProtection &&
            (!PlatformFeatures.isWindows || !controller.splitTunnel.isActive)) {
          return 'Trafic bloqué par le kill switch';
        }
        if (controller.retainedProtectionIsPartial) {
          return 'Protection partielle';
        }
        return 'Cette protection n’est pas confirmée. Ne supposez pas que le trafic est bloqué. Vérifiez les réglages et contactez l’assistance si le problème persiste.';
      }

      // Installed: offered beside Quit while something is engaged. Portable:
      // only as the retry of a stop that failed, since Quit stops by itself.
      // It stays in place, disabled, while the stop it started runs, so that
      // no other button slides under the pointer.
      final offersDisconnect =
          (failed && controller.canDisconnectVpn) ||
          (!portable && engaged) ||
          (_stopRequested && !_quitWhenStopped);
      // Installed: the service (macOS: the network extension) outlives this
      // window with whatever it holds.
      final interfaceOnly =
          !portable && (engaged || stopping || otherBusy || failed);
      // Portable: the first press stops, then closes once that is confirmed.
      // A press while that stop runs, or after it failed, closes at once.
      // macOS: the same for a Disconnect in progress only.
      final stopsBeforeQuit =
          !_quitWhenStopped &&
          !failed &&
          ((portable && engaged) ||
              ((portable || drivesDisconnect) && stopping));
      // Quit now closes without a confirmed stop (it failed, or Quit is
      // pressed again while it runs). Portable: the engine ends with this
      // window and nothing is left to release a kill switch it holds.
      // macOS: the extension keeps the kill switch until the Disconnect
      // reaches its end.
      final quitLeavesProtection =
          releaseNotice == null &&
          !stopsBeforeQuit &&
          ((portable && (failed || stopping || engaged)) ||
              (drivesDisconnect && (failed || stopping)) ||
              leavesKillSwitch);
      return AlertDialog(
        scrollable: true,
        icon: Align(
          alignment: AlignmentDirectional.centerStart,
          child: Container(
            width: 48,
            height: 48,
            decoration: BoxDecoration(
              color: AppTheme.signal.withValues(alpha: 0.18),
              borderRadius: BorderRadius.circular(14),
            ),
            child: const Icon(Icons.power_settings_new_outlined, size: 24),
          ),
        ),
        titleTextStyle: theme.textTheme.headlineSmall,
        title: Text(context.tr('Quitter FuzeVPN ?')),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Divider(height: 1),
            const SizedBox(height: 20),
            Text(
              context.tr(message),
              style: theme.textTheme.bodyLarge?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            if (showProtection) ...[
              const SizedBox(height: 12),
              Text(
                context.tr(protectionStatus()),
                key: const ValueKey('exit-protection-status'),
              ),
            ],
            if (quitLeavesProtection) ...[
              const SizedBox(height: 12),
              Text(
                context.tr(
                  'Si vous quittez maintenant, le kill switch peut continuer à bloquer Internet après la fermeture. Relancez FuzeVPN et choisissez Déconnecter pour le retirer.',
                ),
                key: const ValueKey('exit-protection-persists'),
                style: theme.textTheme.bodyMedium?.copyWith(
                  color: theme.colorScheme.error,
                ),
              ),
            ],
            if (stopping || otherBusy) ...[
              const SizedBox(height: 20),
              const LinearProgressIndicator(),
            ],
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(context.tr('Annuler')),
          ),
          if (offersDisconnect)
            OutlinedButton(
              key: const ValueKey('exit-disconnect'),
              onPressed: stopping || !controller.canDisconnectVpn
                  ? null
                  : _stop,
              child: Text(context.tr('Déconnecter')),
            ),
          // Never disabled: an operation in progress, an update that could
          // not close the window or a kill switch cannot keep the user here.
          FilledButton(
            key: const ValueKey('exit-quit'),
            onPressed: () async {
              // A device removal may have been accepted since the last frame.
              if (stopsBeforeQuit ||
                  (drivesDisconnect && !_quitWhenStopped && _stopping)) {
                await _stopThenQuit();
              } else {
                _confirmQuit();
              }
            },
            child: Text(
              context.tr(
                interfaceOnly
                    ? 'Quitter l’interface FuzeVPN'
                    : 'Quitter FuzeVPN',
              ),
            ),
          ),
        ],
      );
    },
  );
}
