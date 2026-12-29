// SPDX-License-Identifier: MPL-2.0
part of 'app_shell.dart';

class DevicesPage extends StatelessWidget {
  const DevicesPage({super.key, required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    final signedIn = controller.profile != null;
    final disconnectFirst =
        !controller.savedSessionVerificationPending &&
        controller.signInRequiresDisconnect;
    return _PageLayout(
      title: 'Appareils',
      subtitle: 'Gérez les appareils associés à votre compte.',
      maxWidth: 920,
      action: signedIn
          ? IconButton(
              tooltip: context.tr('Actualiser les appareils'),
              onPressed: controller.isLoadingDevices
                  ? null
                  : controller.refreshDevices,
              icon: const Icon(Icons.refresh),
            )
          : null,
      child: !signedIn
          ? _NoticeCard(
              icon: Icons.lock_outline,
              title: 'Connectez-vous pour gérer vos appareils',
              message: 'Vous pourrez voir les appareils associés à votre compte et retirer un accès perdu.',
              detail: disconnectFirst
                  ? context.tr(
                      'Déconnectez le VPN avant de vous connecter à votre compte.',
                    )
                  : null,
              actionLabel: disconnectFirst ? null : 'Se connecter',
              onAction: disconnectFirst
                  ? null
                  : () => unawaited(_showSignInDialog(context, controller)),
            )
          : controller.isLoadingDevices
          ? const Center(
              child: Padding(
                padding: EdgeInsets.all(72),
                child: CircularProgressIndicator(),
              ),
            )
          : !controller.devicesReachable
          ? _NoticeCard(
              icon: Icons.cloud_off_outlined,
              title: 'Service indisponible',
              message: controller.deviceErrorMessage ?? 'La liste de vos appareils ne peut pas être chargée pour le moment.',
              actionLabel: 'Réessayer',
              onAction: controller.refreshDevices,
            )
          : _DeviceList(controller: controller),
    );
  }
}

class _DeviceList extends StatelessWidget {
  const _DeviceList({required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    final count = controller.devices.length;
    final limit = controller.deviceLimit;
    final remaining = limit > count ? limit - count : 0;
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final quotaDescription = remaining == 0
        ? context.tr(
            'Limite atteinte. Retirez un appareil avant d’en ajouter un autre.',
          )
        : context
              .tr('Places disponibles : {count}')
              .replaceAll('{count}', '$remaining');
    final progress = ClipRRect(
      borderRadius: BorderRadius.circular(6),
      child: LinearProgressIndicator(
        value: limit > 0 ? (count / limit).clamp(0.0, 1.0) : 0,
        minHeight: 6,
        backgroundColor: scheme.outlineVariant,
        color: remaining == 0 ? AppTheme.signal : scheme.primary,
        semanticsLabel: context
            .tr('Appareils : {count} / {limit}')
            .replaceAll('{count}', '$count')
            .replaceAll('{limit}', '$limit'),
      ),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (controller.deviceErrorMessage != null) ...[
          _NoticeCard(
            icon: Icons.info_outline,
            title: 'Information',
            message: controller.deviceErrorMessage!,
          ),
          const SizedBox(height: 12),
        ],
        Container(
          padding: const EdgeInsets.all(16),
          decoration: BoxDecoration(
            color: scheme.surface,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: scheme.outlineVariant),
          ),
          child: LayoutBuilder(
            builder: (context, constraints) {
              final inline =
                  constraints.maxWidth >= 600 &&
                  MediaQuery.textScalerOf(context).scale(14) <= 18;
              final summary = Row(
                children: [
                  Container(
                    width: 36,
                    height: 36,
                    decoration: BoxDecoration(
                      color: scheme.primaryContainer,
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Icon(
                      Icons.devices_other_outlined,
                      size: 20,
                      color: scheme.onPrimaryContainer,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          context
                              .tr('Appareils : {count} / {limit}')
                              .replaceAll('{count}', '$count')
                              .replaceAll('{limit}', '$limit'),
                          style: theme.textTheme.titleSmall?.copyWith(
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          quotaDescription,
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: scheme.onSurfaceVariant,
                          ),
                        ),
                      ],
                    ),
                  ),
                  if (inline) ...[
                    const SizedBox(width: 24),
                    SizedBox(width: 128, child: progress),
                  ],
                ],
              );
              return inline
                  ? summary
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [summary, const SizedBox(height: 12), progress],
                    );
            },
          ),
        ),
        if (controller.devices.isNotEmpty) ...[
          const SizedBox(height: 12),
          Container(
            decoration: BoxDecoration(
              color: scheme.surface,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: scheme.outlineVariant),
            ),
            clipBehavior: Clip.antiAlias,
            child: Column(
              children: [
                for (
                  var index = 0;
                  index < controller.devices.length;
                  index++
                ) ...[
                  if (index > 0)
                    Divider(height: 1, color: scheme.outlineVariant),
                  _DeviceRow(
                    controller: controller,
                    device: controller.devices[index],
                  ),
                ],
              ],
            ),
          ),
        ],
        if (controller.devices.isEmpty) ...[
          const SizedBox(height: 12),
          const _NoticeCard(
            icon: Icons.devices_other_outlined,
            title: 'Aucun appareil VPN',
            message: 'Activez le VPN pour ajouter cet appareil à votre compte.',
          ),
        ],
      ],
    );
  }
}

class _DeviceRow extends StatelessWidget {
  const _DeviceRow({required this.controller, required this.device});

  final AppController controller;
  final VpnDevice device;

  @override
  Widget build(BuildContext context) {
    final isCurrentDevice = controller.isCurrentDevice(device);
    final isRevoking = controller.revokingDeviceId == device.deviceId;
    final name = _localizedDeviceName(context, device);
    final detail = _deviceRegistration(context, device);
    final removalLabel = context.tr(
      isRevoking ? 'Retrait…' : 'Retirer l’appareil',
    );
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final identity = Row(
      children: [
        Container(
          width: 36,
          height: 36,
          decoration: BoxDecoration(
            color: scheme.primaryContainer,
            borderRadius: BorderRadius.circular(8),
          ),
          child: Icon(
            isCurrentDevice
                ? Icons.computer_outlined
                : Icons.devices_other_outlined,
            size: 20,
            color: scheme.onPrimaryContainer,
          ),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                name,
                style: theme.textTheme.bodyMedium?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 3),
              Text(
                detail,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: scheme.onSurfaceVariant,
                ),
              ),
            ],
          ),
        ),
      ],
    );
    final badge = Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: scheme.primaryContainer,
        border: Border.all(color: scheme.outlineVariant),
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        PlatformFeatures.isMacOS
            ? _capitalized(context.tr('ce Mac'))
            : context.tr('Cet appareil'),
        style: theme.textTheme.labelSmall?.copyWith(
          color: scheme.onPrimaryContainer,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
    final removalStyle = TextButton.styleFrom(
      foregroundColor: scheme.error,
      minimumSize: const Size(44, 44),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
    );
    final userId = controller.profile?.userId;
    final canRemove =
        userId != null &&
        !controller.isRemovingDevice &&
        !controller.isSigningOut;
    final action = TextButton.icon(
      key: ValueKey('device-remove-${device.deviceId}'),
      style: removalStyle,
      onPressed: canRemove
          ? () => _confirmRevocation(context, controller, userId, device)
          : null,
      icon: isRevoking
          ? const SizedBox(
              width: 16,
              height: 16,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : const Icon(Icons.delete_outline, size: 18),
      label: Text(removalLabel, semanticsLabel: '$removalLabel, $name, $detail'),
    );
    return Container(
      key: ValueKey('device-row-${device.deviceId}'),
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
      decoration: BoxDecoration(
        color: isCurrentDevice
            ? scheme.primaryContainer.withValues(alpha: .45)
            : Colors.transparent,
        border: BorderDirectional(
          start: BorderSide(
            color: isCurrentDevice ? AppTheme.signal : Colors.transparent,
            width: 3,
          ),
        ),
      ),
      child: LayoutBuilder(
        builder: (context, constraints) {
          final stacked =
              constraints.maxWidth < 640 ||
              MediaQuery.textScalerOf(context).scale(14) > 18;
          if (stacked) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                identity,
                const SizedBox(height: 8),
                Wrap(
                  alignment: WrapAlignment.end,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 12,
                  runSpacing: 4,
                  children: [if (isCurrentDevice) badge, action],
                ),
              ],
            );
          }
          return Row(
            children: [
              Expanded(child: identity),
              if (isCurrentDevice) ...[
                const SizedBox(width: 16),
                ConstrainedBox(
                  constraints: BoxConstraints(
                    maxWidth: constraints.maxWidth * .22,
                  ),
                  child: badge,
                ),
              ],
              const SizedBox(width: 16),
              ConstrainedBox(
                constraints: BoxConstraints(
                  maxWidth: constraints.maxWidth * .3,
                ),
                child: action,
              ),
            ],
          );
        },
      ),
    );
  }
}

String _localizedDeviceName(BuildContext context, VpnDevice device) =>
    device.name == 'Appareil sans nom'
    ? context.tr('Appareil sans nom')
    : device.name;

/// Two installations can share a name and a registration time. Show a short
/// reference derived from the binding, never the API identifier itself.
String _deviceRegistration(BuildContext context, VpnDevice device) {
  final digest = sha256.convert(utf8.encode(device.deviceId)).toString();
  final reference = '#${digest.substring(0, 8).toUpperCase()}';
  final created = device.createdAt;
  if (created == null) return reference;
  final date = formatAppDateTime(created, Localizations.localeOf(context));
  return '${context.tr('Ajouté le {date}').replaceAll('{date}', date)} · $reference';
}

Future<void> _confirmRevocation(
  BuildContext pageContext,
  AppController controller,
  String userId,
  VpnDevice device,
) async {
  final context = _lastingContext(pageContext);
  final isCurrentDevice = controller.isCurrentDevice(device);
  final warning = isCurrentDevice
      ? context.tr(
          'Cet appareil est utilisé ici. FuzeVPN va se déconnecter et supprimer son identité VPN locale. Vous devrez le reconnecter pour l’ajouter de nouveau.',
        )
      : context
            .tr(
              'L’accès VPN de « {device} » sera retiré. La révocation peut prendre quelques instants à être appliquée par le serveur VPN.',
            )
            .replaceAll('{device}', _localizedDeviceName(context, device));
  final confirmed = await _confirmVpnRemoval(
    context,
    controller: controller,
    userId: userId,
    title: context.tr('Retirer cet appareil ?'),
    message: '$warning\n\n${_deviceRegistration(context, device)}',
  );
  if (confirmed != true ||
      controller.profile?.userId != userId ||
      controller.isRemovingDevice ||
      controller.isSigningOut) {
    return;
  }
  if (controller.isCurrentDevice(device) != isCurrentDevice) {
    // The device was enrolled (or detached) while the dialog was open.
    // Its consequences changed. Ask again with the current role.
    final updated = controller.devices
        .where((item) => item.deviceId == device.deviceId)
        .firstOrNull;
    if (context.mounted && updated != null) {
      await _confirmRevocation(context, controller, userId, updated);
    }
    return;
  }

  final result = await controller.revokeDevice(device);
  if (!context.mounted) return;
  final remaining = controller.profile?.userId;
  if (remaining != null && remaining != userId) return;
  if (result == DeviceRevocationResult.failed && remaining == null) {
    await _showDeviceRemovalNotice(context, controller, signInRequired: true);
    return;
  }
  final message = switch (result) {
    DeviceRevocationResult.revoked when isCurrentDevice =>
      'Appareil retiré et identité VPN locale supprimée.',
    DeviceRevocationResult.revoked =>
      'Appareil retiré. La révocation est en cours de propagation.',
    DeviceRevocationResult.revokedWithLocalCleanupWarning =>
      controller.deviceErrorMessage ?? 'L’accès VPN a été retiré, mais le nettoyage local n’a pas pu être terminé.',
    DeviceRevocationResult.failed =>
      controller.deviceErrorMessage ?? 'Cet appareil n’a pas pu être retiré.',
  };
  if (result != DeviceRevocationResult.revoked) {
    await _showDeviceRemovalNotice(context, controller, message: message);
    return;
  }
  ScaffoldMessenger.of(context)
      .showSnackBar(SnackBar(content: Text(context.tr(message))));
}

Future<bool?> _confirmVpnRemoval(
  BuildContext context, {
  required AppController controller,
  required String userId,
  required String title,
  required String message,
}) => _showProfileDialog<bool>(
  context: context,
  controller: controller,
  userId: userId,
  builder: (dialogContext) => AlertDialog(
    scrollable: true,
    title: Text(title),
    content: Text(message),
    actions: [
      TextButton(
        onPressed: () => Navigator.of(dialogContext).pop(false),
        child: Text(context.tr('Annuler')),
      ),
      FilledButton.icon(
        style: FilledButton.styleFrom(
          backgroundColor: Theme.of(context).colorScheme.error,
          foregroundColor: Theme.of(context).colorScheme.onError,
        ),
        onPressed: () => Navigator.of(dialogContext).pop(true),
        icon: const Icon(Icons.delete_outline),
        label: Text(context.tr('Retirer')),
      ),
    ],
  ),
);

/// "ce Mac" is catalogued for use inside a sentence; as a badge it starts
/// with a capital (scripts without case are unchanged).
String _capitalized(String text) => text.isEmpty
    ? text
    : '${text.characters.first.toUpperCase()}${text.characters.skip(1)}';
