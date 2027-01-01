// SPDX-License-Identifier: MPL-2.0
part of 'app_shell.dart';

class _ConnectionPage extends StatelessWidget {
  const _ConnectionPage({super.key, required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    final subscriptionRequired = _showsSubscriptionRequiredHero(controller);
    final needsStealthUpdate =
        controller.errorMessage == stealthUpdateRequiredMessage;
    final switchingWhileBlocked = controller.canSwitchFromBlockedAmneziaWg;
    final availableLocations = switchingWhileBlocked
        ? [if (controller.selectedLocation case final location?) location]
        : controller.locations;
    final alternatives =
        (controller.protocolPreference == VpnProtocolPreference.amneziaWg ||
                switchingWhileBlocked) &&
            !controller.isConnectionBusy &&
            (!controller.requiresExplicitDisconnect || switchingWhileBlocked)
        ? {
            if (availableLocations.any(
              (location) =>
                  location.supportedProtocols.contains(VpnProtocol.wireGuard),
            ))
              VpnProtocolPreference.wireGuard: 'WireGuard',
            if (controller.openVpnRuntimeAvailable &&
                availableLocations.any(
                  (location) =>
                      location.supportedProtocols.contains(VpnProtocol.openVpn),
                ))
              VpnProtocolPreference.openVpn: 'OpenVPN',
          }
        : const <VpnProtocolPreference, String>{};
    final state = controller.runtimeVerificationPending
        ? _ConnectionState(
            label: context.tr('État VPN inconnu'),
            description: context.tr(
              'FuzeVPN ne peut pas vérifier l’état du VPN. Réessayez la vérification.',
            ),
            icon: Icons.help_outline,
            color: Theme.of(context).colorScheme.onSurfaceVariant,
          )
        : subscriptionRequired
        ? _ConnectionState(
            label: context.tr(controller.deviceEnrollmentIssue!.title),
            description: context.tr(controller.deviceEnrollmentIssue!.message),
            icon: Icons.workspace_premium_outlined,
            color: AppTheme.warningFor(context),
          )
        : controller.showsLiveState
        ? _connectionState(controller, context)
        : _ConnectionState(
            label: context.tr('Vérification de la protection…'),
            description: context.tr(
              'FuzeVPN vérifie le tunnel et le kill switch avant d’afficher votre état réseau.',
            ),
            icon: Icons.shield_outlined,
            color: Theme.of(context).colorScheme.onSurfaceVariant,
          );
    // Its own notice above says what to do about the session.
    final expiredSessionShown =
        controller.accountSessionExpired &&
        controller.deviceEnrollmentIssue?.kind ==
            DeviceEnrollmentIssueKind.sessionExpired;
    final issueShown =
        controller.deviceEnrollmentIssue != null &&
        !subscriptionRequired &&
        !expiredSessionShown;
    final errorShown =
        !issueShown &&
        !subscriptionRequired &&
        !controller.applicationLocationRequired &&
        controller.errorMessage != null &&
        !(_showsAnotherAccountsVpn(controller) &&
            controller.errorMessage == otherAccountSessionMessage) &&
        controller.errorMessage != controller.locationMigrationMessage &&
        controller.errorMessage != controller.locationMigrationError;
    // The notice of a refused server change then stands alone: it carries the
    // action the error would have had.
    final retriesAfterChange =
        !issueShown &&
        !errorShown &&
        !controller.applicationLocationRequired &&
        controller.locationMigration == null &&
        controller.canRetryWhileBlocked;
    final clockDetail =
        controller.clockLooksWrong && controller.requiresExplicitDisconnect
        ? context.tr(
            'Si Windows ne peut pas la corriger pendant le blocage, déconnectez le VPN, corrigez-la, puis reconnectez-vous.',
          )
        : null;
    // The failed attempt may name the clock itself: its card has the action.
    final clockIsError =
        errorShown && controller.errorMessage == controller.clockNotice;
    final otherAccountNotes = [
      // Unless the state above already says it.
      if (state.description != context.tr(otherAccountSessionMessage))
        otherAccountSessionMessage,
      if (controller.anotherAccountsVpnLacksKillSwitch) 'Votre kill switch ne le protège pas : si ce VPN s’interrompt, votre trafic passe en clair.',
      'Pour utiliser vos réglages, déconnectez-le, puis connectez-vous.',
    ];
    return _PageLayout(
      title: 'Connexion VPN',
      subtitle:
          controller.isInitialized &&
              !subscriptionRequired &&
              controller.vpnStatus == VpnStatus.disconnected
          ? 'Choisissez un emplacement et activez le VPN.'
          : null,
      maxWidth: 1040,
      centerContent: true,
      child: Column(
        children: [
          _ConnectionHero(
            controller: controller,
            state: state,
            enabled:
                controller.isInitialized &&
                !controller.runtimeOwnedByAnotherUser,
            canStop: controller.canStopBeforeInitialized,
          ),
          if (_showsAnotherAccountsVpn(controller)) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: Icons.info_outline,
              title: 'Information',
              message: otherAccountNotes.first,
              detail: otherAccountNotes.length > 1
                  ? otherAccountNotes.skip(1).map(context.tr).join(' ')
                  : null,
            ),
          ],
          // Installed Windows copy only: the service performs the release.
          if (PlatformFeatures.administratorRelease &&
              controller.runtimeOwnedByAnotherUser &&
              controller.updates.canUseInstaller) ...[
            const SizedBox(height: 12),
            _AdministratorReleaseCard(controller: controller),
          ],
          if (controller.isLocationMigrationActive ||
              controller.locationMigrationError != null) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: controller.isLocationMigrationActive
                  ? Icons.sync_outlined
                  : Icons.info_outline,
              title: controller.isLocationMigrationActive
                  ? 'Changement de serveur…'
                  : 'Changement de serveur',
              message:
                  controller.locationMigrationMessage ??
                  controller.locationMigrationError ??
                  'Le changement de serveur est en cours.',
              detail:
                  controller.locationMigrationMessage != null &&
                      controller.locationMigrationError != null &&
                      controller.locationMigrationError !=
                          controller.locationMigrationMessage
                  ? context.tr(controller.locationMigrationError!)
                  : null,
              actionLabel:
                  controller.locationMigration != null &&
                      controller.locationMigrationError != null
                  ? 'Actualiser le suivi'
                  : retriesAfterChange
                  ? 'Réessayer'
                  : null,
              onAction:
                  controller.canPollLocationMigration &&
                      controller.locationMigrationError != null &&
                      !controller.isConnectionBusy
                  ? controller.pollLocationMigrationNow
                  : retriesAfterChange
                  ? controller.retryConnection
                  : null,
            ),
          ],
          if (controller.accountSessionExpired) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: Icons.account_circle_outlined,
              title: 'Session expirée',
              message: 'Votre session a expiré. Connectez-vous de nouveau.',
              detail: context.tr(
                !controller.signInKeepsVpn
                    ? 'Déconnectez le VPN avant de vous connecter à votre compte.'
                    : controller.tunnelHasExceptions
                    ? 'Protection partielle'
                    : 'La protection du VPN reste en place pendant ce temps.',
              ),
              actionLabel: controller.signInKeepsVpn ? 'Se connecter' : null,
              onAction: controller.signInKeepsVpn
                  ? () => unawaited(_showSignInDialog(context, controller))
                  : null,
            ),
          ],
          if (controller.clockNotice case final notice? when !clockIsError) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: Icons.schedule_outlined,
              title: 'À vérifier',
              message: notice,
              detail: clockDetail,
            ),
          ],
          if (controller.splitTunnelNotice case final notice?) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: Icons.warning_amber_outlined,
              title: 'À vérifier',
              message: notice,
            ),
          ],
          if (controller.vpnConfigurationRequested) ...[
            const SizedBox(height: 12),
            const _NoticeCard(
              icon: Icons.info_outline,
              title: 'Information',
              message: vpnConfigurationRequestMessage,
            ),
          ],
          if (_showsRestartOnDemand(controller)) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              key: const ValueKey('connection-restarts-on-demand'),
              icon: Icons.info_outline,
              title: 'Information',
              message: restartsOnDemandMessage,
              actionLabel: 'Déconnecter',
              onAction: () => unawaited(controller.disconnectVpn()),
            ),
          ],
          if (_showsReconnection(controller)) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              key: const ValueKey('connection-reconnects'),
              icon: Icons.sync_outlined,
              title: 'Reconnexion automatique',
              message: reconnectsByItselfMessage,
              actionLabel: 'Déconnecter',
              onAction: () => unawaited(controller.disconnectVpn()),
            ),
          ],
          if (issueShown) ...[
            const SizedBox(height: 12),
            _DeviceEnrollmentIssueCard(
              controller: controller,
              issue: controller.deviceEnrollmentIssue!,
            ),
          ] else if (!subscriptionRequired &&
              controller.applicationLocationRequired) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: Icons.error_outline,
              title: 'À vérifier',
              message: applicationLocationRequiredMessage,
              actionLabel: 'Quitter FuzeVPN',
              onAction: () => unawaited(requestAppExit(context, controller)),
            ),
          ] else if (errorShown) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: _isInformationalNotice(controller)
                  ? Icons.info_outline
                  : Icons.error_outline,
              title: _isInformationalNotice(controller)
                  ? 'Information'
                  : 'À vérifier',
              message:
                  _isConnectionProgressMessage(controller) &&
                      controller.vpnStatus == VpnStatus.blocked
                  ? 'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.'
                  : controller.runtimeVerificationPending &&
                        controller.runtimeVerificationWindowsError != null
                  ? '${context.tr(controller.errorMessage!)}\n${context.tr('Code Windows : {code}').replaceAll('{code}', controller.runtimeVerificationWindowsError.toString())}'
                  : controller.errorMessage!,
              detail: clockIsError ? clockDetail : null,
              actionLabel: _isInformationalNotice(controller)
                  ? null
                  : needsStealthUpdate
                  ? 'Mises à jour'
                  : alternatives.isNotEmpty
                  ? 'Protocole VPN'
                  : controller.canRetryLocationChange ||
                        controller.canRetryWhileBlocked
                  ? 'Réessayer'
                  : 'Diagnostic',
              onAction: _isInformationalNotice(controller)
                  ? null
                  : needsStealthUpdate
                  ? () => _showUpdatesDialog(context, controller)
                  : alternatives.isNotEmpty
                  ? () => _selectAlternativeProtocol(context, alternatives)
                  : controller.canRetryLocationChange ||
                        controller.canRetryWhileBlocked
                  ? controller.retryConnection
                  : () => controller.selectSection(AppSection.help),
            ),
          ] else if (!subscriptionRequired &&
              controller.vpnStatus == VpnStatus.disconnected &&
              controller.connectionPreferenceNotice != null) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: Icons.error_outline,
              title: 'À vérifier',
              message: controller.connectionPreferenceNotice!,
            ),
          ],
        ],
      ),
    );
  }

  Future<void> _selectAlternativeProtocol(
    BuildContext context,
    Map<VpnProtocolPreference, String> alternatives,
  ) async {
    context = _lastingContext(context);
    final selection = await showDialog<VpnProtocolPreference>(
      context: context,
      builder: (dialogContext) => SimpleDialog(
        title: Text(context.tr('Protocole VPN')),
        children: [
          for (final option in alternatives.entries)
            SimpleDialogOption(
              onPressed: () => Navigator.of(dialogContext).pop(option.key),
              child: Text(option.value),
            ),
        ],
      ),
    );
    if (selection != null) {
      await controller.chooseAmneziaWgAlternative(selection);
    }
  }
}

// macOS: a session that this window may stop but did not start.
bool _showsAnotherAccountsVpn(AppController controller) =>
    controller.usesAnotherAccountsVpn && controller.requiresExplicitDisconnect;

// The main button connects meanwhile: the stop has its own.
bool _showsRestartOnDemand(AppController controller) =>
    controller.isInitialized &&
    controller.restartsOnDemand &&
    !controller.isConnectionBusy &&
    controller.canDisconnectVpn;

// Between two attempts, the main button connects as well. The same stop ends
// the attempts and the rule above.
bool _showsReconnection(AppController controller) =>
    controller.isInitialized &&
    controller.reconnectsByItself &&
    controller.canDisconnectVpn &&
    !_showsRestartOnDemand(controller);

bool _showsSubscriptionRequiredHero(AppController controller) =>
    controller.isInitialized &&
    !controller.runtimeVerificationPending &&
    !controller.runtimeOwnedByAnotherUser &&
    !controller.requiresExplicitDisconnect &&
    !controller.isConnectionBusy &&
    controller.deviceEnrollmentIssue?.kind ==
        DeviceEnrollmentIssueKind.subscriptionRequired;

// These legacy controller messages describe pending work, not a failed action.
// Do not infer this from `blocked`: an actual failure can also retain protection.
bool _isConnectionProgressMessage(AppController controller) => const {
  'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.',
  'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.',
  'Changement de serveur en cours…',
}.contains(controller.errorMessage);

// A connect the user cancelled is no failure (L-Cancel): its notice only says
// that a prepared kill switch still blocks traffic until Disconnect.
bool _isInformationalNotice(AppController controller) =>
    _isConnectionProgressMessage(controller) ||
    controller.errorMessage == connectionCancelledBlockedMessage;

enum _ConnectionIntent {
  verifyRuntime,
  cancel,
  disconnect,
  account,
  verifySession,
  connect;

  static _ConnectionIntent current(AppController controller) {
    if (controller.runtimeVerificationPending) return verifyRuntime;
    if (controller.canCancelConnection &&
        !controller.requiresExplicitDisconnect &&
        (controller.vpnStatus == VpnStatus.preparing ||
            controller.vpnStatus == VpnStatus.connecting)) {
      return cancel;
    }
    if (controller.canCancelConnection || controller.requiresExplicitDisconnect) {
      return disconnect;
    }
    if (_showsSubscriptionRequiredHero(controller)) return account;
    if (controller.savedSessionVerificationPending &&
        !controller.canResumeOffline) {
      return verifySession;
    }
    return connect;
  }

  Future<void> run(BuildContext context, AppController controller) async {
    // The native state can change before Flutter paints the next frame.
    // Never let an outdated Connect button release a new protection.
    if (!context.mounted || current(controller) != this) return;
    switch (this) {
      case verifyRuntime:
        await controller.retryRuntimeVerification();
      case cancel:
      case disconnect:
        await controller.disconnectVpn();
      case account:
        await _openAccountDestination(context, controller);
      case verifySession:
        await controller.retrySavedSessionVerification();
      case connect:
        if (controller.profile == null &&
            !controller.savedSessionVerificationPending) {
          await _showSignInDialog(context, controller, resumeConnection: true);
        } else {
          await controller.quickConnect();
        }
    }
  }
}

class _ConnectionHero extends StatelessWidget {
  const _ConnectionHero({
    required this.controller,
    required this.state,
    required this.enabled,
    required this.canStop,
  });

  final AppController controller;
  final _ConnectionState state;
  final bool enabled;
  final bool canStop;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final theme = Theme.of(context);
      final textScale = MediaQuery.textScalerOf(context).scale(14) / 14;
      final wide = constraints.maxWidth >= 700 * math.max(1, textScale);
      final subscriptionRequired = _showsSubscriptionRequiredHero(controller);
      final hasNotice =
          controller.isLocationMigrationActive ||
          controller.locationMigrationError != null ||
          controller.splitTunnelNotice != null ||
          controller.clockNotice != null ||
          controller.accountSessionExpired ||
          controller.vpnConfigurationRequested ||
          _showsRestartOnDemand(controller) ||
          _showsReconnection(controller) ||
          (controller.deviceEnrollmentIssue != null && !subscriptionRequired) ||
          ((controller.errorMessage != null ||
                  _showsAnotherAccountsVpn(controller) ||
                  controller.applicationLocationRequired) &&
              !subscriptionRequired);
      final panelPadding = wide && !hasNotice ? 28.0 : 20.0;
      // This panel has a fixed dark surface in both themes. Its status colors
      // therefore follow the dark palette independently of the app theme.
      final statusColor = !controller.showsLiveState
          ? const Color(0xFFB8C4CC)
          : subscriptionRequired
          ? const Color(0xFFFFBE70)
          : switch (controller.vpnStatus) {
              VpnStatus.connected
                  when controller.usesAnotherAccountsVpn ||
                      controller.tunnelScopeUnknown =>
                AppTheme.ivory,
              VpnStatus.connected => const Color(0xFF66D9AA),
              VpnStatus.blocked => const Color(0xFFFFBE70),
              VpnStatus.error => const Color(0xFFFF8C85),
              _ => AppTheme.ivory,
            };
      final status = Semantics(
        liveRegion: true,
        excludeSemantics: true,
        label:
            '${context.tr('État VPN : {status}').replaceAll('{status}', state.label)}\n${state.description}',
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(state.icon, color: statusColor, size: 18),
                const SizedBox(width: 9),
                Expanded(
                  child: Text(
                    context.tr('État du tunnel'),
                    style: theme.textTheme.labelMedium?.copyWith(
                      color: AppTheme.ivory.withValues(alpha: 0.76),
                      letterSpacing: AppTheme.tracking(context, 0.5),
                    ),
                  ),
                ),
              ],
            ),
            SizedBox(height: hasNotice ? 10 : 16),
            Text(
              state.label,
              style: theme.textTheme.headlineLarge?.copyWith(
                color: statusColor,
                fontSize: hasNotice ? 30 : (wide ? 38 : 32),
                fontWeight: FontWeight.w800,
                height: AppTheme.headingHeight(context, 1.08),
                letterSpacing: AppTheme.tracking(context, -1.1),
              ),
            ),
            SizedBox(height: hasNotice ? 8 : 12),
            Text(
              state.description,
              style: theme.textTheme.bodyMedium?.copyWith(
                color: AppTheme.ivory.withValues(alpha: 0.8),
                height: 1.5,
              ),
            ),
          ],
        ),
      );
      // The button stops the running command. While it is still preparing
      // or connecting with nothing armed, that only cancels it; in any other
      // case (a location change that begins by disconnecting, a renewal of a
      // tunnel that is up, a retained protection) it disconnects.
      final intent = _ConnectionIntent.current(controller);
      final (icon, label) = switch (intent) {
        _ConnectionIntent.verifyRuntime || _ConnectionIntent.verifySession =>
          (Icons.refresh, 'Réessayer'),
        _ConnectionIntent.cancel => (Icons.close, 'Annuler'),
        _ConnectionIntent.disconnect => (Icons.lock_open_outlined, 'Déconnecter'),
        _ConnectionIntent.account => (Icons.account_circle_outlined, 'Mon compte'),
        _ConnectionIntent.connect => (Icons.power_settings_new, 'Connexion rapide'),
      };
      final button = FilledButton.icon(
        key: const ValueKey('connection-primary-action'),
        style: FilledButton.styleFrom(
          backgroundColor: AppTheme.signal,
          foregroundColor: AppTheme.brand,
          disabledBackgroundColor: AppTheme.signal.withValues(alpha: 0.22),
          disabledForegroundColor: AppTheme.ivory.withValues(alpha: 0.58),
          minimumSize: const Size(0, 48),
          padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 15),
          textStyle: theme.textTheme.labelLarge?.copyWith(
            fontWeight: FontWeight.w700,
          ),
        ),
        // A running connection, reconnection or renewal can always be
        // stopped, also before the controller is initialized. Any other busy
        // cause (a disconnect in progress included) keeps the button off.
        onPressed: controller.canCancelConnection ||
                ((enabled || canStop) &&
                    !controller.isConnectionBusy &&
                    (!controller.isSigningIn ||
                        controller.requiresExplicitDisconnect))
            ? () => intent.run(context, controller)
            : null,
        icon: Icon(icon),
        label: Text(context.tr(label), textAlign: TextAlign.center),
      );
      // Discard any gesture in progress when the action changes under it.
      final action = KeyedSubtree(key: ValueKey(intent), child: button);
      // The runtime state is unknown: retrying stays passive, and this is
      // the explicit stop of whatever may still be running or blocking.
      final forceDisconnect =
          controller.runtimeVerificationPending && controller.canDisconnectVpn
          ? OutlinedButton.icon(
              key: const ValueKey('connection-force-disconnect'),
              style: OutlinedButton.styleFrom(
                foregroundColor: AppTheme.ivory,
                side: BorderSide(color: AppTheme.ivory.withValues(alpha: 0.6)),
                minimumSize: const Size(0, 48),
                padding: const EdgeInsets.symmetric(
                  horizontal: 22,
                  vertical: 15,
                ),
                textStyle: theme.textTheme.labelLarge?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              onPressed: () => controller.disconnectVpn(),
              icon: const Icon(Icons.lock_open_outlined),
              label: Text(
                context.tr('Déconnecter'),
                textAlign: TextAlign.center,
              ),
            )
          : null;
      return Container(
        key: const ValueKey('connection-control-panel'),
        decoration: BoxDecoration(
          color: theme.colorScheme.surface,
          border: Border.all(color: theme.dividerColor),
          borderRadius: BorderRadius.circular(10),
        ),
        clipBehavior: Clip.antiAlias,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Container(
              color: AppTheme.network,
              padding: EdgeInsets.all(panelPadding),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  Expanded(
                    child: hasNotice && wide
                        ? status
                        : Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              status,
                              const SizedBox(height: 24),
                              Align(
                                alignment: AlignmentDirectional.centerStart,
                                child: forceDisconnect == null
                                    ? action
                                    : Wrap(
                                        spacing: 12,
                                        runSpacing: 10,
                                        children: [action, forceDisconnect],
                                      ),
                              ),
                            ],
                          ),
                  ),
                  if (hasNotice && wide) ...[
                    const SizedBox(width: 24),
                    SizedBox(
                      width: 194,
                      child: forceDisconnect == null
                          ? action
                          : Column(
                              mainAxisSize: MainAxisSize.min,
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: [
                                action,
                                const SizedBox(height: 10),
                                forceDisconnect,
                              ],
                            ),
                    ),
                  ] else if (wide) ...[
                    const SizedBox(width: 28),
                    _TunnelIllustration(
                      icon: state.icon,
                      statusColor: statusColor,
                    ),
                  ],
                ],
              ),
            ),
            _ConnectionSummary(controller: controller, enabled: enabled),
          ],
        ),
      );
    },
  );
}

// Abstract network geometry, never a map or a claim about a live endpoint.
// Keeping it static also respects reduced motion and widget-test settling.
class _TunnelIllustration extends StatelessWidget {
  const _TunnelIllustration({required this.icon, required this.statusColor});

  final IconData icon;
  final Color statusColor;

  @override
  Widget build(BuildContext context) => ExcludeSemantics(
    child: SizedBox(
      width: 240,
      height: 220,
      child: Stack(
        alignment: Alignment.center,
        children: [
          const Positioned.fill(
            child: CustomPaint(painter: _TunnelNetworkPainter()),
          ),
          Container(
            width: 96,
            height: 112,
            decoration: BoxDecoration(
              color: AppTheme.network,
              border: Border.all(color: AppTheme.ivory.withValues(alpha: 0.2)),
              borderRadius: BorderRadius.circular(12),
            ),
            child: Icon(icon, color: statusColor, size: 48),
          ),
        ],
      ),
    ),
  );
}

class _TunnelNetworkPainter extends CustomPainter {
  const _TunnelNetworkPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final line = Paint()
      ..color = AppTheme.ivory.withValues(alpha: 0.11)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1;
    final orbit = Rect.fromCenter(
      center: center,
      width: size.width * 0.89,
      height: size.height * 0.86,
    );
    canvas.drawOval(orbit, line);
    canvas.drawOval(orbit.deflate(25), line);
    final nodes = [
      Offset(size.width * 0.12, size.height * 0.27),
      Offset(size.width * 0.84, size.height * 0.18),
      Offset(size.width * 0.91, size.height * 0.69),
      Offset(size.width * 0.19, size.height * 0.83),
    ];
    for (final node in nodes) {
      canvas.drawLine(node, center, line);
      canvas.drawCircle(node, 9, Paint()..color = AppTheme.network);
      canvas.drawCircle(node, 9, line);
      canvas.drawCircle(
        node,
        3,
        Paint()..color = AppTheme.signal.withValues(alpha: 0.78),
      );
    }
    final crosshair = Paint()
      ..color = AppTheme.ivory.withValues(alpha: 0.2)
      ..strokeWidth = 1;
    for (final point in [
      Offset(size.width * 0.5, 8),
      Offset(size.width * 0.5, size.height - 8),
    ]) {
      canvas.drawLine(point.translate(-4, 0), point.translate(4, 0), crosshair);
      canvas.drawLine(point.translate(0, -4), point.translate(0, 4), crosshair);
    }
  }

  @override
  bool shouldRepaint(_TunnelNetworkPainter oldDelegate) => false;
}

class _ConnectionSummary extends StatelessWidget {
  const _ConnectionSummary({required this.controller, required this.enabled});

  final AppController controller;
  final bool enabled;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final connected = controller.vpnStatus == VpnStatus.connected;
    final location = connected
        ? controller.tunnelLocation
        : controller.selectedLocation;
    final locationInfo = Row(
      children: [
        Container(
          width: 52,
          height: 52,
          alignment: Alignment.center,
          decoration: BoxDecoration(
            color: colors.surfaceContainerHighest.withValues(alpha: 0.42),
            border: Border.all(color: theme.dividerColor),
            borderRadius: BorderRadius.circular(8),
          ),
          child: location != null
              ? _CountryFlag(
                  countryCode: location.countryCode,
                  width: 34,
                  height: 23,
                )
              : Icon(
                  Icons.location_on_outlined,
                  color: colors.onSurfaceVariant,
                ),
        ),
        const SizedBox(width: 14),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                context.tr('Emplacement sélectionné'),
                style: theme.textTheme.labelMedium?.copyWith(
                  color: colors.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 5),
              Text(
                location == null
                    ? context.tr(
                        connected
                            ? 'Emplacement du tunnel non confirmé'
                            : 'Aucun emplacement disponible',
                      )
                    : controller.locationNames
                          .name(location)
                          .label(AppLocalizations.of(context).strings),
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w700,
                  fontSize: 19,
                  letterSpacing: AppTheme.tracking(context, -0.25),
                ),
              ),
            ],
          ),
        ),
      ],
    );
    final chooseLocation = OutlinedButton.icon(
      key: const ValueKey('connection-location-action'),
      onPressed: enabled
          ? () => controller.selectSection(AppSection.locations)
          : null,
      icon: const Icon(Icons.swap_horiz, size: 19),
      label: Text(
        context.tr('Choisir un emplacement'),
        textAlign: TextAlign.center,
      ),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
          child: LayoutBuilder(
            builder: (context, constraints) {
              final textScale = MediaQuery.textScalerOf(context).scale(14) / 14;
              final wide = constraints.maxWidth >= 620 * math.max(1, textScale);
              return wide
                  ? Row(
                      children: [
                        Expanded(child: locationInfo),
                        const SizedBox(width: 24),
                        SizedBox(width: 236, child: chooseLocation),
                      ],
                    )
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        locationInfo,
                        const SizedBox(height: 16),
                        chooseLocation,
                      ],
                    );
            },
          ),
        ),
        _ConnectionDetails(controller: controller),
      ],
    );
  }
}

/// Keep timer ticks and traffic samples local to the details. Resolving the
/// selected location above can require walking the entire catalogue.
class _ConnectionDetails extends StatefulWidget {
  const _ConnectionDetails({required this.controller});

  final AppController controller;

  @override
  State<_ConnectionDetails> createState() => _ConnectionDetailsState();
}

class _ConnectionDetailsState extends State<_ConnectionDetails> {
  Timer? _timer;
  TrafficStatistics? _traffic;
  TrafficSampleKey? _trafficKey;
  bool _trafficReading = false;

  @override
  void initState() {
    super.initState();
    WindowBridge.presentation.addListener(_followWindow);
    if (WindowBridge.presentation.value.visible) _startTimer();
  }

  /// Nothing is refreshed for a window nobody can see. Once it shows again,
  /// the duration and the counters are brought up to date at once.
  void _followWindow() {
    final visible = WindowBridge.presentation.value.visible;
    if (visible == (_timer != null)) return;
    if (!visible) {
      _timer?.cancel();
      _timer = null;
      _trafficKey = null;
      return;
    }
    _startTimer();
    setState(() {});
    unawaited(_refreshTraffic());
  }

  void _startTimer() {
    _timer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (!mounted) return;
      if (widget.controller.vpnStatus != VpnStatus.connected) {
        _trafficKey = null;
      }
      if (widget.controller.connectedAt != null) setState(() {});
      // Counters are read every 2 seconds, only while this page shows a
      // connected tunnel.
      if (timer.tick.isOdd) unawaited(_refreshTraffic());
    });
  }

  Future<void> _refreshTraffic() async {
    final controller = widget.controller;
    if (_trafficReading || controller.vpnStatus != VpnStatus.connected) {
      return;
    }
    final key = controller.trafficSampleKey;
    final timer = _timer;
    _trafficReading = true;
    try {
      final traffic = await controller.trafficStatistics();
      if (!mounted ||
          _timer != timer ||
          widget.controller != controller ||
          controller.trafficSampleKey != key ||
          controller.vpnStatus != VpnStatus.connected) {
        return;
      }
      if (_trafficKey == key && _traffic == traffic) return;
      setState(() {
        _traffic = traffic;
        _trafficKey = key;
      });
    } finally {
      _trafficReading = false;
    }
  }

  @override
  void dispose() {
    WindowBridge.presentation.removeListener(_followWindow);
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final connected = controller.vpnStatus == VpnStatus.connected;
    final protocol = connected
        ? controller.activeProtocol ?? controller.vpnProtocol
        : controller.vpnProtocol;
    // With no attempt under way, the choice is shown. After a failure,
    // `vpnProtocol` is only the last step tried, or the default restored by
    // a change of preference. Blocked traffic is such a failure with the
    // kill switch holding: no tunnel is up to name either.
    final showAutomatic =
        (controller.vpnStatus == VpnStatus.disconnected ||
            controller.vpnStatus == VpnStatus.error ||
            controller.vpnStatus == VpnStatus.blocked) &&
        controller.protocolPreference == VpnProtocolPreference.automatic;
    final traffic = connected && _trafficKey == controller.trafficSampleKey
        ? _traffic
        : null;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 14),
      decoration: BoxDecoration(
        color: colors.surfaceContainerHighest.withValues(alpha: 0.22),
        border: Border(top: BorderSide(color: theme.dividerColor)),
      ),
      child: Wrap(
        spacing: 28,
        runSpacing: 10,
        children: [
          _ConnectionDetail(
            icon: Icons.vpn_key_outlined,
            label: context.tr('Protocole VPN'),
            value: !connected && controller.protocolPreferenceUnreadable
                ? context.tr('Statut indisponible')
                : showAutomatic
                ? context.tr('Automatique')
                : switch (protocol) {
                    VpnProtocol.wireGuard => 'WireGuard',
                    VpnProtocol.openVpn => 'OpenVPN',
                    VpnProtocol.amneziaWg => 'AmneziaWG',
                    VpnProtocol.stealth => context.tr('Furtif'),
                  },
          ),
          if (connected && controller.connectedAt != null)
            _ConnectionDetail(
              icon: Icons.schedule_outlined,
              label: context.tr('Durée de connexion'),
              value: _formatDuration(controller.connectedDuration),
            ),
          if (traffic != null) ...[
            _ConnectionDetail(
              key: const ValueKey('connection-traffic-received'),
              icon: Icons.arrow_downward_rounded,
              label: context.tr('Reçu'),
              value: formatByteCount(
                traffic.received,
                Localizations.localeOf(context),
                context.tr,
              ),
            ),
            _ConnectionDetail(
              key: const ValueKey('connection-traffic-sent'),
              icon: Icons.arrow_upward_rounded,
              label: context.tr('Envoyé'),
              value: formatByteCount(
                traffic.sent,
                Localizations.localeOf(context),
                context.tr,
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _ConnectionDetail extends StatelessWidget {
  const _ConnectionDetail({
    super.key,
    required this.icon,
    required this.label,
    required this.value,
  });

  final IconData icon;
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Icon(
        icon,
        size: 17,
        color: Theme.of(context).colorScheme.onSurfaceVariant,
      ),
      const SizedBox(width: 8),
      Flexible(
        child: Text(
          context
              .tr('{label} : {value}')
              .replaceAll('{label}', label)
              .replaceAll('{value}', value),
          style: Theme.of(context).textTheme.bodySmall
              ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
        ),
      ),
    ],
  );
}

/// Offered while another Windows account's VPN runtime holds this PC (M6):
/// an administrator can release it, which disconnects that account's VPN
/// and removes its kill switch.
class _AdministratorReleaseCard extends StatefulWidget {
  const _AdministratorReleaseCard({required this.controller});

  final AppController controller;

  @override
  State<_AdministratorReleaseCard> createState() =>
      _AdministratorReleaseCardState();
}

class _AdministratorReleaseCardState extends State<_AdministratorReleaseCard> {
  bool _running = false;

  Future<void> _release() async {
    setState(() => _running = true);
    RuntimeReleaseStatus status;
    try {
      status = await widget.controller.releaseRuntimeAsAdministrator();
    } catch (_) {
      status = RuntimeReleaseStatus.failed;
    }
    if (!mounted) return;
    setState(() => _running = false);
    final message = switch (status) {
      RuntimeReleaseStatus.released =>
        'Le VPN de l’autre compte Windows a été libéré.',
      RuntimeReleaseStatus.cancelled =>
        'La demande d’administrateur a été annulée. Rien n’a été modifié.',
      RuntimeReleaseStatus.refused => 'Ces identifiants ne sont pas ceux d’un administrateur de ce PC. Rien n’a été modifié.',
      RuntimeReleaseStatus.unsupported =>
        'La libération par un administrateur n’est pas disponible ici.',
      RuntimeReleaseStatus.failed => 'Le service VPN n’a pas pu libérer le VPN de l’autre compte. Réessayez.',
    };
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(context.tr(message))));
  }

  @override
  Widget build(BuildContext context) => KeyedSubtree(
    key: const ValueKey('administrator-release'),
    child: _NoticeCard(
      icon: Icons.admin_panel_settings_outlined,
      title: 'Action requise',
      message: 'Un administrateur de ce PC peut libérer le VPN laissé actif par un autre compte Windows. Cela déconnecte le VPN de cet autre compte et retire son kill switch.',
      actionLabel: 'Libérer en tant qu’administrateur',
      onAction: _running ? null : _release,
    ),
  );
}
