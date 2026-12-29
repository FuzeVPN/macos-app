// SPDX-License-Identifier: MPL-2.0
part of 'app_shell.dart';

enum _SettingsCategory { general, connection, privacy, updates }

/// The categories this system shows: macOS has no in-app updater.
List<_SettingsCategory> get _visibleSettingsCategories => [
  for (final category in _SettingsCategory.values)
    if (category != _SettingsCategory.updates || PlatformFeatures.inAppUpdates)
      category,
];

class _SettingsPage extends StatefulWidget {
  const _SettingsPage({
    super.key,
    required this.controller,
    required this.openProtocolSettings,
  });

  final AppController controller;
  final bool openProtocolSettings;

  @override
  State<_SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<_SettingsPage> {
  late _SettingsCategory _category = widget.openProtocolSettings
      ? _SettingsCategory.connection
      : _SettingsCategory.general;
  final _panelsKey = GlobalKey();
  final _languageFieldKey = GlobalKey<FormFieldState<AppLanguage>>();
  final _languageErrorKey = GlobalKey();
  int _languageAttempt = 0;
  bool _restoringLanguageSelection = false;
  AppController get controller => widget.controller;

  Widget _warning(String message) => Padding(
    padding: const EdgeInsets.all(20),
    child: Semantics(
      container: true,
      liveRegion: true,
      child: Text(
        context.tr(message),
        style: TextStyle(color: Theme.of(context).colorScheme.error),
      ),
    ),
  );

  Future<void> _selectLanguage(AppLanguage? value) async {
    if (value == null || _restoringLanguageSelection) return;
    final attempt = ++_languageAttempt;
    final error = await controller.setLanguage(value);
    if (!mounted || attempt != _languageAttempt) return;
    final field = _languageFieldKey.currentState;
    if (field != null && field.value != controller.language) {
      // A failed save leaves the controller's persisted language unchanged.
      // didChange also invokes onChanged; restoring must not enqueue a retry.
      _restoringLanguageSelection = true;
      try {
        field.didChange(controller.language);
      } finally {
        _restoringLanguageSelection = false;
      }
    }
    if (error == null) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || attempt != _languageAttempt) return;
      final target = _languageErrorKey.currentContext;
      if (target != null) {
        unawaited(Scrollable.ensureVisible(target, alignment: 0.5));
      }
    });
  }

  @override
  Widget build(BuildContext context) => SafeArea(
    child: LayoutBuilder(
      builder: (context, constraints) {
        final general = <Widget>[
          _SettingsPanel(
            icon: Icons.palette_outlined,
            title: 'Général',
            subtitle: PlatformFeatures.isMacOS
                ? 'Apparence, langue et intégration à macOS.'
                : 'Apparence, langue et intégration à Windows.',
            children: [
              Text(
                context.tr('Apparence'),
                style: Theme.of(context).textTheme.titleMedium,
              ),
              const SizedBox(height: 12),
              _SettingsSegmentedControl<ThemeMode>(
                segments: [
                  ButtonSegment(
                    value: ThemeMode.light,
                    icon: const Icon(Icons.light_mode_outlined),
                    label: Text(context.tr('Clair')),
                  ),
                  ButtonSegment(
                    value: ThemeMode.dark,
                    icon: const Icon(Icons.dark_mode_outlined),
                    label: Text(context.tr('Sombre')),
                  ),
                  ButtonSegment(
                    value: ThemeMode.system,
                    icon: const Icon(Icons.settings_brightness_outlined),
                    label: Text(context.tr('Système')),
                  ),
                ],
                selected: {controller.themeMode},
                onSelectionChanged: (value) => controller.setTheme(value.first),
              ),
              if (controller.preferenceError(PreferenceField.theme)
                  case final error?)
                _warning(error),
              const SizedBox(height: 20),
              // A node of its own, or its action becomes the one of the card.
              Semantics(
                container: true,
                child: DropdownButtonFormField<AppLanguage>(
                  key: _languageFieldKey,
                  initialValue: controller.language,
                  isExpanded: true,
                  itemHeight: null,
                  menuMaxHeight: 440,
                  decoration: InputDecoration(
                    labelText: context.tr('Langue'),
                    prefixIcon: const Icon(Icons.language_outlined),
                  ),
                  items: AppLanguage.sortedValues
                      .map(
                        (value) => DropdownMenuItem(
                          value: value,
                          child: Row(
                            children: [
                              if (value == AppLanguage.system)
                                const Icon(Icons.language_outlined, size: 24)
                              else
                                _CountryFlag(
                                  countryCode: value.flagCountryCode!,
                                  width: 24,
                                  height: 16,
                                ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Text(
                                  AppLocalizations.of(context).strings
                                      .languageName(value),
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  textDirection: value == AppLanguage.system
                                      ? Directionality.of(context)
                                      : value.isRightToLeft
                                      ? TextDirection.rtl
                                      : TextDirection.ltr,
                                ),
                              ),
                            ],
                          ),
                        ),
                      )
                      .toList(growable: false),
                  onChanged: _selectLanguage,
                ),
              ),
              if (controller.languageSettingsError case final error?)
                Padding(
                  key: _languageErrorKey,
                  padding: const EdgeInsets.only(top: 12),
                  child: Semantics(
                    key: const ValueKey('settings-language-error'),
                    container: true,
                    liveRegion: true,
                    child: Text(
                      context.tr(error),
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.error,
                      ),
                    ),
                  ),
                ),
            ],
          ),
          _SettingsPanel(
            icon: PlatformFeatures.isMacOS
                ? Icons.laptop_mac_outlined
                : Icons.window_outlined,
            // Rendered "macOS" on a Mac (PlatformFeatures.adaptWording).
            title: 'Windows',
            subtitle: PlatformFeatures.isMacOS
                ? 'Choisissez comment FuzeVPN fonctionne avec macOS.'
                : 'Démarrage et notifications.',
            edgeToEdge: true,
            children: [
              SwitchListTile(
                secondary: const Icon(Icons.power_settings_new_outlined),
                title: Text(
                  context.tr(
                    PlatformFeatures.isMacOS
                        ? 'Lancer FuzeVPN à l’ouverture de session'
                        : 'Lancer avec Windows',
                  ),
                ),
                // Without a menu bar icon, the runner opens the window.
                subtitle:
                    PlatformFeatures.isMacOS && !controller.menuBarIconVisible
                    ? null
                    : Text(
                        context.tr(
                          PlatformFeatures.isMacOS
                              ? 'FuzeVPN démarre dans la barre des menus lorsque vous ouvrez votre session.'
                              : 'Démarre discrètement près de l’horloge, sans ouvrir la fenêtre.',
                        ),
                      ),
                value: controller.launchWithWindows,
                onChanged: controller.isUninstallingNetworkExtension
                    ? null
                    : controller.setLaunchWithWindows,
              ),
              if (controller.preferenceError(PreferenceField.launch)
                  case final error?)
                _warning(error),
              const Divider(height: 1),
              if (PlatformFeatures.trayVisibilitySetting) ...[
                SwitchListTile(
                  key: const ValueKey('settings-menu-bar-icon'),
                  secondary: const Icon(Icons.menu_open_outlined),
                  title: Text(
                    context.tr('Afficher l’icône dans la barre des menus'),
                  ),
                  value: controller.menuBarIconVisible,
                  onChanged: controller.setMenuBarIconVisible,
                ),
                if (controller.preferenceError(PreferenceField.menuBar)
                    case final error?)
                  _warning(error),
                const Divider(height: 1),
              ],
              SwitchListTile(
                secondary: const Icon(Icons.notifications_none_outlined),
                title: Text(context.tr('Notifications Windows')),
                subtitle: Text(
                  context.tr(
                    'Affiche uniquement les connexions, interruptions inattendues et erreurs importantes.',
                  ),
                ),
                value: controller.showsNotifications,
                onChanged: controller.setWindowsNotifications,
              ),
              if (controller.preferenceError(PreferenceField.notifications)
                  case final error?)
                _warning(error),
              if (PlatformFeatures.networkExtension) ...[
                const Divider(height: 1),
                _NetworkExtensionTile(controller: controller),
              ],
            ],
          ),
        ];

        // A restored session can use another account's routes, or an older
        // policy. Keep its description separate from the saved preferences.
        final verifyingRoutes = controller.runtimeVerificationPending ||
            !controller.showsLiveState;
        final showAppliedRoutes = PlatformFeatures.routeBasedLeakProtection &&
            (controller.vpnStatus == VpnStatus.connected || verifyingRoutes);
        final privacy = <Widget>[
          if (showAppliedRoutes) ...[
            Card(
              key: const ValueKey('settings-active-routing'),
              child: ListTile(
                leading: const Icon(Icons.alt_route_outlined),
                title: Text(
                  context.tr(verifyingRoutes ? 'État VPN inconnu' : 'VPN connecté'),
                ),
                subtitle: Text(
                  verifyingRoutes
                      ? context.tr('Portée de la protection inconnue')
                      : [
                          _connectionState(controller, context).description,
                          if (controller.appliedTunnel?.appliedSplitMode ==
                              'include')
                            context.tr(
                              'Certaines demandes DNS peuvent passer hors du VPN.',
                            ),
                        ].join('\n'),
                ),
              ),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(4, 12, 4, 4),
              child: Text(
                context.tr('Réglages de la prochaine connexion'),
                style: Theme.of(context).textTheme.titleMedium,
              ),
            ),
          ],
          _SettingsPanel(
            icon: Icons.shield_outlined,
            title: 'Sécurité',
            subtitle: PlatformFeatures.routeBasedLeakProtection
                ? 'Sur macOS, les règles de routage du VPN s’appliquent aussi au DNS et à WebRTC.'
                : 'Protections appliquées à votre ordinateur.',
            edgeToEdge: true,
            children: [
              if (PlatformFeatures.networkExtension &&
                  controller.vpnConfigurationRequested)
                ListTile(
                  leading: const Icon(Icons.info_outline),
                  title: Text(context.tr(vpnConfigurationRequestMessage)),
                ),
              SwitchListTile(
                secondary: const Icon(Icons.shield_outlined),
                title: Text(context.tr('Kill switch')),
                subtitle: Text(
                  context.tr(
                    // The initial authorization and a missing extension can
                    // both leave macOS without a blocking route.
                    PlatformFeatures.isMacOS
                        ? 'Le kill switch limite le trafic en cas de coupure. Avant son activation ou si l’extension réseau s’arrête, du trafic peut passer hors du VPN.'
                        : 'Connecté, votre trafic reste toujours dans le tunnel. Le kill switch bloque aussi Internet pendant la connexion, la reconnexion, après une coupure, un plantage ou un redémarrage. Sans lui, rien n’est bloqué hors connexion.',
                  ),
                ),
                value: controller.killSwitchEnabled,
                onChanged: controller.canChangeNetworkProtection
                    ? controller.setKillSwitch
                    : null,
              ),
              if (controller.securityGroupError case final error?)
                _warning(error),
              if (controller.securityNeedsReload &&
                  !controller.requiresExplicitDisconnect &&
                  !controller.restartsOnDemand)
                _NetworkPreferenceRecovery(controller: controller),
              const Divider(height: 1),
              // The extension does not install independent rules for these
              // preferences. Do not offer switches that imply otherwise.
              if (PlatformFeatures.routeBasedLeakProtection)
                ListTile(
                  key: const ValueKey('settings-vm-routing'),
                  leading: const Icon(Icons.computer_outlined),
                  title: Text(
                    context.tr(
                      'Les machines virtuelles en mode pont contournent le VPN. En mode NAT, elles suivent les routes du Mac.',
                    ),
                  ),
                )
              else ...[
                SwitchListTile(
                  secondary: const Icon(Icons.dns_outlined),
                  title: Text(context.tr('Protection DNS')),
                  subtitle: Text(
                    context.tr(
                      'Connecté, le DNS hors du tunnel est toujours bloqué. Ce réglage demande aussi aux serveurs OpenVPN de bloquer le DNS hors du tunnel.',
                    ),
                  ),
                  value: controller.dnsProtectionEnabled,
                  onChanged: controller.canChangeNetworkProtection
                      ? controller.setDnsProtection
                      : null,
                ),
                const Divider(height: 1),
                SwitchListTile(
                  secondary: const Icon(Icons.public_outlined),
                  title: Text(context.tr('Protection WebRTC')),
                  subtitle: Text(
                    context.tr(
                      'Connecté, tout le trafic UDP et TCP hors du tunnel est bloqué, WebRTC compris, que ce réglage soit activé ou non.',
                    ),
                  ),
                  value: controller.webRtcProtectionEnabled,
                  onChanged: controller.canChangeNetworkProtection
                      ? controller.setWebRtcProtection
                      : null,
                ),
              ],
              const Divider(height: 1),
              // The routes above stop where split tunneling sends
              // traffic outside the VPN (exclusions, or everything not
              // listed in inclusion mode), WebRTC included.
              Padding(
                key: const ValueKey('settings-split-tunnel-exception'),
                padding: const EdgeInsets.fromLTRB(20, 16, 20, 0),
                child: Text(
                  context.tr(
                    'Exception : le trafic que le tunnel fractionné fait passer hors du VPN utilise votre connexion habituelle, sans ces protections, WebRTC compris.',
                  ),
                  style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
                ),
              ),
              // In inclusion mode the tunnel is not the primary network
              // service of macOS, which may ask other resolvers.
              if (PlatformFeatures.routeBasedLeakProtection &&
                  !showAppliedRoutes &&
                  controller.splitTunnel.effectiveMode == 'include')
                Padding(
                  key: const ValueKey('settings-split-tunnel-dns-exception'),
                  padding: const EdgeInsets.fromLTRB(20, 8, 20, 0),
                  child: Text(
                    context.tr(
                      'Comme seules les adresses de votre liste passent par le VPN, certaines demandes DNS peuvent aussi passer en dehors.',
                    ),
                    style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                      color: Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                  ),
                ),
              // Only show how to allow LAN traffic when it is not already
              // exempt. macOS does not route DHCP through the tunnel.
              if (switch (controller.splitTunnel.effectiveMode) {
                'include' => false,
                'exclude' => !controller.splitTunnel.exemptsLocalAddresses(
                  ipv4Only: controller.ipv4OnlyEnabled,
                ),
                _ => true,
              })
                Padding(
                  key: const ValueKey('settings-local-network-note'),
                  padding: const EdgeInsets.fromLTRB(20, 16, 20, 0),
                  child: Text(
                    PlatformFeatures.isMacOS
                        ? [
                            'Tunnel fractionné',
                            'Exclure du VPN',
                            'Accès au réseau local',
                          ].map(context.tr).join(' › ')
                        : context.tr(
                            'Connecté, le réseau local (imprimantes, NAS, machines virtuelles) est injoignable et les nouvelles machines virtuelles ou appareils partagés n’obtiennent pas d’adresse. Pour y accéder, utilisez le tunnel fractionné en mode exclusion avec « Accès au réseau local ».',
                          ),
                    style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                      color: Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                  ),
                ),
              const SizedBox(height: 16),
              const Divider(height: 1),
              SwitchListTile(
                secondary: const Icon(Icons.block_outlined),
                title: Text(context.tr('IPv4 uniquement')),
                subtitle: Text(context.tr('Bloque l’IPv6 pendant le VPN.')),
                value: controller.ipv4OnlyEnabled,
                onChanged: controller.canChangeNetworkProtection
                    ? controller.setIpv4Only
                    : null,
              ),
              if (controller.ipv4OnlySettingsError case final error?)
                _warning(error),
              if (controller.requiresExplicitDisconnect ||
                  controller.restartsOnDemand)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: Text(
                    [
                      if (controller.restartsOnDemand) restartsOnDemandMessage,
                      'Déconnectez le VPN pour modifier ces protections.',
                    ].map(context.tr).join(' '),
                  ),
                ),
              const Divider(height: 1),
              _AdBlockerSwitch(controller: controller),
            ],
          ),
          _SplitTunnelPanel(controller: controller),
        ];

        final amneziaWgAvailable = controller.amneziaWgAvailable;
        final stealthAvailable = controller.stealthAvailable;
        final preference = controller.protocolPreference;
        // Stealth is always offered. AmneziaWG is offered where a server
        // and this build support it.
        final choiceAvailable =
            !controller.protocolPreferenceUnreadable &&
            (preference != VpnProtocolPreference.amneziaWg || amneziaWgAvailable);
        final protocolDescription = switch (preference) {
          VpnProtocolPreference.automatic => 'FuzeVPN privilégie le dernier protocole utilisé avec succès et garde le premier qui fonctionne.',
          VpnProtocolPreference.wireGuard => 'Le plus rapide. Connexion quasi instantanée et débits élevés, avec un chiffrement moderne : le bon choix au quotidien, pour le streaming et les jeux.',
          VpnProtocolPreference.openVpn => 'La valeur sûre. Un protocole éprouvé depuis plus de vingt ans, audité à plusieurs reprises et reconnu pour sa fiabilité.',
          VpnProtocolPreference.amneziaWg => 'Pour les réseaux qui bloquent WireGuard. À choisir seulement si la connexion échoue autrement : le tunnel fractionné n’y est pas disponible.',
          VpnProtocolPreference.stealth => 'En dernier recours, pour les réseaux qui bloquent tous les VPN. Plus lent que les autres protocoles : à utiliser seulement si aucun autre ne se connecte.',
        };
        final protocolNotice = switch (preference) {
          _ when controller.protocolPreferenceUnreadable =>
            controller.connectionPreferenceNotice,
          VpnProtocolPreference.amneziaWg when !amneziaWgAvailable =>
            'Aucun emplacement compatible n’est disponible pour ce protocole.',
          VpnProtocolPreference.stealth
              when !stealthAvailable && !controller.stealthUpdateRequired =>
            'Le mode furtif est indisponible.',
          _ => null,
        };
        final connection = <Widget>[
          _SettingsPanel(
            icon: Icons.sync_outlined,
            title: 'Connexion',
            subtitle: 'Connexion et reconnexion automatiques.',
            edgeToEdge: true,
            children: [
              SwitchListTile(
                secondary: const Icon(Icons.login_outlined),
                title: Text(context.tr('Connexion au démarrage')),
                subtitle: Text(
                  context.tr(
                    'Se connecte automatiquement au dernier emplacement utilisé.',
                  ),
                ),
                value: controller.autoConnectOnLaunch,
                onChanged: controller.setAutoConnectOnLaunch,
              ),
              if (controller.preferenceError(PreferenceField.autoConnect)
                  case final error?)
                _warning(error),
              const Divider(height: 1),
              SwitchListTile(
                secondary: const Icon(Icons.sync_outlined),
                title: Text(context.tr('Reconnexion automatique')),
                subtitle: Text(
                  context.tr(
                    'Rétablit le VPN après une sortie de veille ou un changement de réseau.',
                  ),
                ),
                value: controller.automaticReconnectEnabled,
                onChanged: controller.setAutomaticReconnect,
              ),
              if (controller.securityGroupError case final error?)
                _warning(error),
            ],
          ),
          _SettingsPanel(
            icon: Icons.tune_outlined,
            title: 'Protocole VPN',
            subtitle: 'Choisissez le moteur VPN utilisé.',
            children: [
              _SettingsSegmentedControl<VpnProtocolPreference>(
                segments: [
                  ButtonSegment(
                    value: VpnProtocolPreference.automatic,
                    label: Text(context.tr('Automatique')),
                  ),
                  const ButtonSegment(
                    value: VpnProtocolPreference.wireGuard,
                    label: Text('WireGuard'),
                  ),
                  const ButtonSegment(
                    value: VpnProtocolPreference.openVpn,
                    label: Text('OpenVPN'),
                  ),
                  if (amneziaWgAvailable)
                    const ButtonSegment(
                      value: VpnProtocolPreference.amneziaWg,
                      label: Text('AmneziaWG'),
                    ),
                  ButtonSegment(
                    value: VpnProtocolPreference.stealth,
                    label: Text(context.tr('Furtif')),
                  ),
                ],
                selected: {if (choiceAvailable) preference},
                onSelectionChanged:
                    controller.requiresExplicitDisconnect ||
                        controller.isConnectionBusy
                    ? null
                    : (value) => controller.setProtocolPreference(value.first),
              ),
              if (controller.preferenceError(PreferenceField.protocol)
                  case final error?)
                _warning(error),
              if (choiceAvailable) ...[
                const SizedBox(height: 16),
                Text(
                  context.tr(protocolDescription),
                  key: const ValueKey('protocol-description'),
                  style: TextStyle(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
                ),
              ],
              if (protocolNotice != null) ...[
                const SizedBox(height: 16),
                Text(
                  context.tr(protocolNotice),
                  key: const ValueKey('protocol-notice'),
                  style: TextStyle(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
                ),
              ],
              if (controller.stealthUpdateRequired) ...[
                const SizedBox(height: 16),
                Text(context.tr(stealthUpdateRequiredMessage)),
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: TextButton.icon(
                    key: const ValueKey('stealth-show-updates'),
                    onPressed: () => _showUpdatesDialog(context, controller),
                    icon: const Icon(Icons.system_update_alt),
                    label: Text(context.tr('Mises à jour')),
                  ),
                ),
              ],
            ],
          ),
        ];

        final panels = switch (_category) {
          _SettingsCategory.general => general,
          _SettingsCategory.connection => connection,
          _SettingsCategory.privacy => privacy,
          _SettingsCategory.updates => <Widget>[
            WindowsUpdatePanel(
              controller: controller.updates,
              canInstall: controller.canInstallUpdate,
              installationError: controller.updateInstallationError,
              onInstall: controller.installPreparedUpdate,
            ),
          ],
        };
        final wide =
            constraints.maxWidth >= 960 &&
            MediaQuery.textScalerOf(context).scale(14) <= 18;
        final compactCategories =
            constraints.maxWidth < 620 ||
            MediaQuery.textScalerOf(context).scale(14) > 18;
        String categoryLabel(_SettingsCategory category) =>
            context.tr(switch (category) {
              _SettingsCategory.general => 'Général',
              _SettingsCategory.connection => 'Connexion',
              _SettingsCategory.privacy => 'Sécurité',
              _SettingsCategory.updates => 'Mises à jour',
            });
        IconData categoryIcon(_SettingsCategory category) => switch (category) {
          _SettingsCategory.general => Icons.palette_outlined,
          _SettingsCategory.connection => Icons.sync_outlined,
          _SettingsCategory.privacy => Icons.shield_outlined,
          _SettingsCategory.updates => Icons.system_update_alt,
        };
        final panelList = Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            for (var index = 0; index < panels.length; index++) ...[
              if (index > 0) const SizedBox(height: 20),
              panels[index],
            ],
          ],
        );
        final scrollingPanels = KeyedSubtree(
          key: _panelsKey,
          child: SingleChildScrollView(
            key: ValueKey('settings-content-${_category.name}'),
            padding: const EdgeInsets.only(bottom: 24),
            child: panelList,
          ),
        );
        return Padding(
          padding: EdgeInsets.fromLTRB(
            constraints.maxWidth >= 760 ? 24 : 16,
            constraints.maxWidth >= 760 ? 24 : 16,
            constraints.maxWidth >= 760 ? 24 : 16,
            0,
          ),
          child: Align(
            alignment: Alignment.topCenter,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 1040),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const _PageHeading(title: 'Réglages'),
                  const SizedBox(height: 20),
                  if (wide)
                    Expanded(
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          SizedBox(
                            width: 208,
                            child: SingleChildScrollView(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.stretch,
                                children: [
                                  for (final category
                                      in _visibleSettingsCategories)
                                    Padding(
                                      padding: const EdgeInsets.only(bottom: 4),
                                      child: ChoiceChip(
                                        key: ValueKey(
                                          'settings-category-${category.name}',
                                        ),
                                        avatar: Icon(
                                          categoryIcon(category),
                                          size: 18,
                                          color: _category == category
                                              ? Theme.of(context)
                                                    .colorScheme
                                                    .onSecondaryContainer
                                              : Theme.of(context)
                                                    .colorScheme
                                                    .primary,
                                        ),
                                        label: SizedBox(
                                          width: 116,
                                          child: Text(categoryLabel(category)),
                                        ),
                                        showCheckmark: false,
                                        side: BorderSide(
                                          color: _category == category
                                              ? Theme.of(context)
                                                    .colorScheme
                                                    .outlineVariant
                                              : Colors.transparent,
                                        ),
                                        shape: RoundedRectangleBorder(
                                          borderRadius: BorderRadius.circular(
                                            12,
                                          ),
                                        ),
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 12,
                                          vertical: 10,
                                        ),
                                        backgroundColor: Colors.transparent,
                                        selectedColor: Theme.of(context)
                                            .colorScheme
                                            .surface,
                                        selected: _category == category,
                                        onSelected: (selected) {
                                          if (selected) {
                                            setState(
                                              () => _category = category,
                                            );
                                          }
                                        },
                                      ),
                                    ),
                                ],
                              ),
                            ),
                          ),
                          const SizedBox(width: 32),
                          Expanded(child: scrollingPanels),
                        ],
                      ),
                    )
                  else ...[
                    if (compactCategories)
                      Semantics(
                        label: context.tr('Réglages'),
                        child: DropdownButtonFormField<_SettingsCategory>(
                          key: const ValueKey('settings-category-selector'),
                          initialValue: _category,
                          isExpanded: true,
                          itemHeight: null,
                          decoration: const InputDecoration(
                            prefixIcon: Icon(Icons.tune_outlined),
                          ),
                          items: [
                            for (final category in _visibleSettingsCategories)
                              DropdownMenuItem(
                                value: category,
                                child: Text(categoryLabel(category)),
                              ),
                          ],
                          onChanged: (category) {
                            if (category != null) {
                              setState(() => _category = category);
                            }
                          },
                        ),
                      )
                    else
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          for (final category in _visibleSettingsCategories)
                            ChoiceChip(
                              key: ValueKey(
                                'settings-category-${category.name}',
                              ),
                              // A category keeps its emblem when selected.
                              // Material 3 otherwise paints an animated check
                              // and selection scrim over this avatar.
                              showCheckmark: false,
                              avatar: Icon(
                                categoryIcon(category),
                                size: 18,
                                color: _category == category
                                    ? Theme.of(context)
                                          .colorScheme
                                          .onSecondaryContainer
                                    : Theme.of(context).colorScheme.primary,
                              ),
                              label: Text(categoryLabel(category)),
                              selected: _category == category,
                              onSelected: (selected) {
                                if (selected) {
                                  setState(() => _category = category);
                                }
                              },
                            ),
                        ],
                      ),
                    const SizedBox(height: 16),
                    Expanded(child: scrollingPanels),
                  ],
                ],
              ),
            ),
          ),
        );
      },
    ),
  );
}

class _SettingsPanel extends StatelessWidget {
  const _SettingsPanel({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.children,
    this.edgeToEdge = false,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final List<Widget> children;
  final bool edgeToEdge;

  @override
  Widget build(BuildContext context) => Card(
    clipBehavior: Clip.antiAlias,
    child: ListTileTheme(
      data: ListTileTheme.of(context).copyWith(
        contentPadding: const EdgeInsets.symmetric(horizontal: 22, vertical: 8),
        minVerticalPadding: 10,
        iconColor: Theme.of(context).colorScheme.onSurfaceVariant,
        titleTextStyle: Theme.of(context).textTheme.titleSmall,
        subtitleTextStyle: Theme.of(context).textTheme.bodyMedium
            ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.all(22),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Container(
                  width: 40,
                  height: 40,
                  decoration: BoxDecoration(
                    color: AppTheme.signal.withValues(alpha: 0.18),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Icon(icon, size: 20),
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        context.tr(title),
                        style: Theme.of(context).textTheme.titleLarge,
                      ),
                      const SizedBox(height: 6),
                      Text(
                        context.tr(subtitle),
                        style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                          height: 1.4,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const Divider(height: 1),
          if (edgeToEdge)
            Padding(
              padding: const EdgeInsets.only(bottom: 4),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: children,
              ),
            )
          else
            Padding(
              padding: const EdgeInsets.all(22),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: children,
              ),
            ),
        ],
      ),
    ),
  );
}

class _SettingsSegmentedControl<T> extends StatelessWidget {
  const _SettingsSegmentedControl({
    required this.segments,
    required this.selected,
    required this.onSelectionChanged,
    this.showSelectedIcon = false,
  });

  final List<ButtonSegment<T>> segments;
  final Set<T> selected;
  final ValueChanged<Set<T>>? onSelectionChanged;

  /// Replaces the selected segment's icon with a check mark.
  final bool showSelectedIcon;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final painter = TextPainter(
        textDirection: Directionality.of(context),
        textScaler: MediaQuery.textScalerOf(context),
        maxLines: 1,
      );
      var segmentWidth = 0.0;
      for (final segment in segments) {
        final label = segment.label;
        painter.text = TextSpan(
          text: label is Text ? label.data ?? '' : '',
          style: Theme.of(context).textTheme.labelLarge,
        );
        painter.layout();
        segmentWidth = math.max(
          segmentWidth,
          painter.width + (segment.icon == null ? 0 : 32) + 40,
        );
      }
      painter.dispose();
      final vertical = constraints.maxWidth < segmentWidth * segments.length;
      return SegmentedButton<T>(
        // Flutter caches the expansion mode on the render object. A vertical
        // control inside the scroll view must not keep horizontal expansion.
        key: ValueKey(vertical),
        emptySelectionAllowed: selected.isEmpty,
        showSelectedIcon: showSelectedIcon,
        direction: vertical ? Axis.vertical : Axis.horizontal,
        expandedInsets: vertical ? null : EdgeInsets.zero,
        segments: segments,
        selected: selected,
        onSelectionChanged: onSelectionChanged,
      );
    },
  );
}

/// The account's DNS ad blocker. Unlike the protections above it, the
/// servers apply it within seconds, so it stays editable while connected.
class _AdBlockerSwitch extends StatefulWidget {
  const _AdBlockerSwitch({required this.controller});

  final AppController controller;

  @override
  State<_AdBlockerSwitch> createState() => _AdBlockerSwitchState();
}

class _AdBlockerSwitchState extends State<_AdBlockerSwitch> {
  @override
  void initState() {
    super.initState();
    // Another device may have changed the choice: read it each time the
    // switch appears, once the current frame is built.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) unawaited(widget.controller.refreshDnsFilter());
    });
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final settings = controller.dnsFilter;
    final busy = controller.isLoadingDnsFilter || controller.isSavingDnsFilter;
    final error = controller.dnsFilterErrorMessage;
    final muted = Theme.of(context).textTheme.bodyMedium
        ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        SwitchListTile(
          key: const ValueKey('ad-blocker-enabled'),
          secondary: const Icon(Icons.block_outlined),
          title: Text(context.tr('Bloquer la pub et le pistage')),
          subtitle: Text(
            context.tr(
              'Bloque les domaines de publicité et de pistage connus.',
            ),
          ),
          value: controller.adBlockingShown,
          onChanged: settings == null || busy ? null : controller.setAdBlocking,
        ),
        if (settings != null && !settings.available)
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 4, 20, 16),
            child: Text(
              context.tr(
                'Le bloqueur de pub est momentanément indisponible. Votre choix est conservé.',
              ),
              style: muted,
            ),
          ),
        if (error != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 4, 12, 12),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    context.tr(error),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
                const SizedBox(width: 12),
                TextButton(
                  key: const ValueKey('ad-blocker-retry'),
                  onPressed: busy ? null : controller.refreshDnsFilter,
                  child: Text(context.tr('Réessayer')),
                ),
              ],
            ),
          ),
      ],
    );
  }
}

/// Only a corrupt record offers a reset. A locked keychain can be retried.
class _NetworkPreferenceRecovery extends StatefulWidget {
  const _NetworkPreferenceRecovery({
    required this.controller,
    this.split = false,
  });

  final AppController controller;
  final bool split;

  @override
  State<_NetworkPreferenceRecovery> createState() =>
      _NetworkPreferenceRecoveryState();
}

class _NetworkPreferenceRecoveryState
    extends State<_NetworkPreferenceRecovery> {
  String get _prefix => widget.split ? 'split-tunnel' : 'security';
  bool get _canReset => widget.split
      ? widget.controller.splitTunnelCanReset
      : widget.controller.securityCanReset;
  Future<void> _retry({bool discardCorrupt = false}) => widget.split
      ? widget.controller.retrySplitTunnelSettings(
          discardCorrupt: discardCorrupt,
        )
      : widget.controller.retrySecuritySettings(discardCorrupt: discardCorrupt);

  Future<void> _confirmReset() async {
    final controller = widget.controller;
    final split = widget.split;
    final prefix = _prefix;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(context.tr(split ? 'Tunnel fractionné' : 'Sécurité')),
        content: Text(
          context.tr(
            split
                ? 'Les réglages du tunnel fractionné enregistrés sont illisibles.'
                : 'Les réglages de sécurité enregistrés sont illisibles. Les protections par défaut restent activées.',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(context.tr('Annuler')),
          ),
          TextButton(
            key: ValueKey('$prefix-reset-confirm'),
            onPressed: () => Navigator.pop(context, true),
            child: Text(context.tr('Supprimer')),
          ),
        ],
      ),
    );
    if (confirmed == true &&
        mounted &&
        identical(controller, widget.controller) &&
        split == widget.split &&
        controller.canChangeNetworkProtection &&
        _canReset) {
      await _retry(discardCorrupt: true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final editable = widget.controller.canChangeNetworkProtection;
    return Padding(
      padding: const EdgeInsets.fromLTRB(20, 0, 20, 16),
      child: Wrap(
        spacing: 12,
        children: [
          TextButton(
            key: ValueKey('$_prefix-retry'),
            onPressed: editable ? _retry : null,
            child: Text(context.tr('Réessayer')),
          ),
          if (_canReset)
            TextButton(
              key: ValueKey('$_prefix-reset'),
              onPressed: editable ? _confirmReset : null,
              child: Text(context.tr('Supprimer')),
            ),
        ],
      ),
    );
  }
}

class _SplitTunnelPanel extends StatefulWidget {
  const _SplitTunnelPanel({required this.controller});

  final AppController controller;

  @override
  State<_SplitTunnelPanel> createState() => _SplitTunnelPanelState();
}

class _SplitTunnelPanelState extends State<_SplitTunnelPanel> {
  final _rangeController = TextEditingController();
  final _rangeFocus = FocusNode();
  bool _addingEntry = false;
  String? _rangeError;

  AppController get _controller => widget.controller;

  @override
  void dispose() {
    _rangeController.dispose();
    _rangeFocus.dispose();
    super.dispose();
  }

  Future<void> _addEntry() async {
    final controller = _controller;
    if (_addingEntry || !controller.canChangeNetworkProtection) return;
    String? error;
    final next = controller.splitTunnel.withAddedEntry(
      _rangeController.text,
      error: (value) => error = value,
    );
    setState(() {
      _rangeError = error;
      _addingEntry = next != null;
    });
    if (next == null) return;
    await controller.setSplitTunnel(next);
    if (!mounted) return;
    setState(() => _addingEntry = false);
    // The security queue can also decline a write if the VPN started.
    // Only a committed write publishes the submitted settings.
    if (identical(controller.splitTunnel, next) &&
        controller.splitTunnelSettingsError == null) {
      _rangeController.clear();
    } else {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted &&
            controller.section == AppSection.settings &&
            controller.canChangeNetworkProtection &&
            _rangeFocus.context != null) {
          _rangeFocus.requestFocus();
        }
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final settings = _controller.splitTunnel;
    final editable = !_addingEntry && _controller.canChangeNetworkProtection;
    final needsDisconnect =
        _controller.requiresExplicitDisconnect || _controller.restartsOnDemand;
    final exclude = settings.mode == SplitTunnelMode.exclude;
    // Both the tunnel and standby route all IPv6 traffic to a blocking
    // interface in this mode. Keep saved IPv6 exclusions editable.
    final ipv4ExclusionsOnly =
        PlatformFeatures.isMacOS && exclude && _controller.ipv4OnlyEnabled;
    final inactiveIpv6 = ipv4ExclusionsOnly
        ? Text(['Inactif', 'IPv4 uniquement'].map(context.tr).join(' — '))
        : null;
    final muted = Theme.of(context).textTheme.bodyMedium?.copyWith(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
      height: 1.4,
    );
    void save(SplitTunnelSettings next) => _controller.setSplitTunnel(next);
    return _SettingsPanel(
      icon: Icons.call_split_outlined,
      title: 'Tunnel fractionné',
      subtitle: 'Choisissez les adresses qui passent par le VPN ou en dehors.',
      edgeToEdge: true,
      children: [
        SwitchListTile(
          key: const ValueKey('split-tunnel-enabled'),
          secondary: const Icon(Icons.call_split_outlined),
          title: Text(context.tr('Activer le tunnel fractionné')),
          subtitle: settings.enabled || PlatformFeatures.isMacOS
              ? null
              : Text(context.tr('Désactivé, tout le trafic passe par le VPN.')),
          value: settings.enabled,
          onChanged: editable && !_controller.splitTunnelNeedsReload
              ? (value) => save(settings.copyWith(enabled: value))
              : null,
        ),
        if (settings.enabled) ...[
          const Divider(height: 1),
          Padding(
            padding: const EdgeInsets.fromLTRB(22, 16, 22, 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _SettingsSegmentedControl<SplitTunnelMode>(
                  segments: [
                    ButtonSegment(
                      value: SplitTunnelMode.exclude,
                      label: Text(context.tr('Exclure du VPN')),
                    ),
                    ButtonSegment(
                      value: SplitTunnelMode.include,
                      label: Text(context.tr('Seulement via le VPN')),
                    ),
                  ],
                  selected: {settings.mode},
                  onSelectionChanged: editable
                      ? (value) => save(settings.copyWith(mode: value.first))
                      : null,
                ),
                if (!PlatformFeatures.isMacOS ||
                    settings.effectiveMode == 'include') ...[
                  const SizedBox(height: 12),
                  Text(
                    context.tr(
                      exclude
                          ? 'Tout passe par le VPN, sauf les adresses de la liste.'
                          : PlatformFeatures.isMacOS
                          ? 'Seules les adresses de la liste passent par le VPN. Le reste utilise votre connexion habituelle. Si l’emplacement ne transporte pas l’IPv6, les plages IPv6 de la liste restent bloquées.'
                          : 'Seules les adresses de la liste passent par le VPN, et jamais en dehors, même sans kill switch. Le reste utilise votre connexion habituelle. Si l’emplacement ne transporte pas l’IPv6, les plages IPv6 de la liste restent bloquées.',
                    ),
                    style: muted,
                  ),
                ],
              ],
            ),
          ),
          if (exclude) ...[
            const Divider(height: 1),
            SwitchListTile(
              key: const ValueKey('split-tunnel-lan'),
              secondary: const Icon(Icons.lan_outlined),
              title: Text(context.tr('Accès au réseau local')),
              // macOS only exempts the LAN of the primary interface.
              subtitle: PlatformFeatures.isMacOS
                  ? null
                  : Text(
                      context.tr(
                        'Imprimantes, NAS et appareils de la maison restent joignables hors du VPN.',
                      ),
                    ),
              value: settings.allowLocalNetwork,
              onChanged: editable
                  ? (value) => save(settings.copyWith(allowLocalNetwork: value))
                  : null,
            ),
          ],
          const Divider(height: 1),
          if (settings.ranges.isEmpty && settings.domains.isEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(22, 16, 22, 4),
              child: Text(
                exclude
                    ? context.tr('Aucune adresse exclue pour l’instant.')
                    : PlatformFeatures.isMacOS
                    ? ['Tunnel fractionné', 'Inactif'].map(context.tr).join(' — ')
                    : context.tr(
                        'Ajoutez au moins une adresse : sinon, tout le trafic passe par le VPN.',
                      ),
                style: muted,
              ),
            )
          else ...[
            for (final range in settings.ranges)
              ListTile(
                key: ValueKey('split-tunnel-range-${range.cidr}'),
                leading: const Icon(Icons.router_outlined),
                title: Text(range.toString(), textDirection: TextDirection.ltr),
                subtitle: range.isIpv6 ? inactiveIpv6 : null,
                // While locked, the list is shown without any edit control.
                trailing: editable
                    ? _TargetIconButton(
                        action: context.tr('Retirer'),
                        target: range.toString(),
                        icon: Icons.close,
                        onPressed: () => save(settings.withoutRange(range)),
                      )
                    : null,
              ),
            for (final domain in settings.domains)
              ListTile(
                key: ValueKey('split-tunnel-domain-${domain.name}'),
                leading: const Icon(Icons.language_outlined),
                title: Text(
                  domain.displayName,
                  textDirection: TextDirection.ltr,
                ),
                subtitle: Text(context.tr('Ce domaine et ses sous-domaines')),
                trailing: editable
                    ? _TargetIconButton(
                        action: context.tr('Retirer'),
                        target: domain.displayName,
                        icon: Icons.close,
                        onPressed: () => save(settings.withoutDomain(domain)),
                      )
                    : null,
              ),
          ],
          if (!needsDisconnect)
            Padding(
              padding: const EdgeInsets.fromLTRB(22, 12, 22, 8),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    child: TextField(
                      key: const ValueKey('split-tunnel-range-field'),
                      controller: _rangeController,
                      focusNode: _rangeFocus,
                      enabled: editable,
                      textDirection: TextDirection.ltr,
                      decoration: InputDecoration(
                        labelText: context.tr(
                          'Adresse IP, plage CIDR ou domaine',
                        ),
                        hintText: '192.168.1.0/24, example.com',
                        errorText: _rangeError == null
                            ? null
                            : context.tr(_rangeError!),
                        errorMaxLines: 3,
                      ),
                      onSubmitted: (_) => _addEntry(),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Padding(
                    padding: const EdgeInsets.only(top: 6),
                    child: FilledButton.tonal(
                      key: const ValueKey('split-tunnel-add'),
                      onPressed: editable ? _addEntry : null,
                      child: Text(context.tr('Ajouter')),
                    ),
                  ),
                ],
              ),
            ),
          if (settings.domains.isNotEmpty)
            for (final note
                in exclude || !PlatformFeatures.isMacOS
                    ? [
                        'Les sites hébergés sur les mêmes adresses IP qu’un domaine de la liste suivent la même règle.',
                        if (PlatformFeatures.isMacOS)
                          'Quand macOS ajoute une adresse à ces exclusions, il peut couper des connexions en cours, même celles d’autres applications.',
                      ]
                    : const [
                        'Les sites hébergés sur les mêmes adresses IP qu’un domaine de la liste passent aussi par le VPN, sauf s’ils ne partagent que l’adresse d’un sous-domaine.',
                        'Une application réglée sur son propre DNS chiffré, comme certains navigateurs, peut joindre ces domaines et leurs sous-domaines hors du VPN.',
                      ])
              Padding(
                padding: const EdgeInsets.fromLTRB(22, 8, 22, 0),
                child: Text(context.tr(note), style: muted),
              ),
          // On macOS these standby routes require an effective split plan.
          if (!PlatformFeatures.isMacOS || settings.isActive)
            Padding(
              padding: const EdgeInsets.fromLTRB(22, 8, 22, 16),
              child: Text(
                context.tr(switch ((exclude, PlatformFeatures.isMacOS)) {
                  (true, true) when ipv4ExclusionsOnly => 'Si le kill switch prend le relais, seules les exclusions IPv4 par plage ou réseau local restent actives. Les domaines exclus sont bloqués.',
                  (true, true) => 'Si le kill switch prend le relais, les plages exclues et le réseau local autorisé restent accessibles, mais les domaines exclus sont bloqués.',
                  (true, false) => 'Le DNS passe toujours par le VPN. Avec le kill switch, ces exceptions restent actives si le VPN se coupe.',
                  (false, true) => 'Si le kill switch prend le relais, le blocage s’étend au-delà des adresses de la liste.',
                  (false, false) => 'Le DNS passe toujours par le VPN. Avec le kill switch, les adresses de la liste restent bloquées si le VPN se coupe.',
                }),
                style: muted,
              ),
            ),
        ],
        if (needsDisconnect)
          Padding(
            padding: const EdgeInsets.all(20),
            child: Text(
              context.tr(
                'Déconnectez le VPN pour modifier le tunnel fractionné.',
              ),
            ),
          ),
        if (_controller.splitTunnelSettingsError case final error?)
          Padding(
            padding: const EdgeInsets.all(20),
            child: Text(
              context.tr(error),
              style: TextStyle(color: Theme.of(context).colorScheme.error),
            ),
          ),
        if (_controller.splitTunnelNeedsReload && !needsDisconnect)
          _NetworkPreferenceRecovery(controller: _controller, split: true),
      ],
    );
  }
}

/// Shared by the settings and the sign-in window.
Future<void> _confirmNetworkExtensionUninstall(
  BuildContext context,
  AppController controller,
) async {
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      key: const ValueKey('uninstall-network-extension-dialog'),
      scrollable: true,
      title: Text(dialogContext.tr('Désinstaller l’extension réseau ?')),
      content: Text(
        dialogContext.tr(
          'La configuration VPN et l’extension réseau de FuzeVPN seront retirées de ce Mac. FuzeVPN ne s’ouvrira plus à l’ouverture de session. Votre prochaine connexion les réinstallera et macOS vous demandera de nouveau votre accord.',
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(dialogContext.tr('Annuler')),
        ),
        FilledButton(
          key: const ValueKey('uninstall-network-extension-confirm'),
          style: FilledButton.styleFrom(
            backgroundColor: Theme.of(dialogContext).colorScheme.error,
            foregroundColor: Theme.of(dialogContext).colorScheme.onError,
          ),
          onPressed: () => Navigator.of(dialogContext).pop(true),
          child: Text(dialogContext.tr('Désinstaller')),
        ),
      ],
    ),
  );
  // Refused by the controller if the VPN was engaged meanwhile.
  if (confirmed == true) await controller.uninstallNetworkExtension();
}

/// macOS: removes the VPN configuration and the network extension. Offered
/// only while nothing of the VPN is engaged, and confirmed first: the
/// configuration goes before macOS asks anything. The user's next connection
/// installs them again.
class _NetworkExtensionTile extends StatelessWidget {
  const _NetworkExtensionTile({required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    final engaged = controller.requiresExplicitDisconnect;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        // A node of its own, or the removal becomes the action of the card.
        Semantics(
          container: true,
          child: ListTile(
            key: const ValueKey('settings-uninstall-network-extension'),
            leading: const Icon(Icons.extension_off_outlined),
            title: Text(context.tr('Désinstaller l’extension réseau')),
            subtitle: engaged
                ? Text(
                    context.tr(
                      'Le VPN est géré par l’extension réseau de macOS. Utilisez Déconnecter pour l’arrêter.',
                    ),
                  )
                : null,
            trailing: controller.isUninstallingNetworkExtension
                ? const SizedBox.square(
                    dimension: 20,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : null,
            enabled: controller.canUninstallNetworkExtension,
            onTap: controller.canUninstallNetworkExtension
                ? () => unawaited(
                    _confirmNetworkExtensionUninstall(context, controller),
                  )
                : null,
          ),
        ),
        if (controller.networkExtensionMessage != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 0, 20, 16),
            child: _NetworkExtensionMessage(controller: controller),
          ),
      ],
    );
  }
}

/// The outcome of the last removal.
class _NetworkExtensionMessage extends StatelessWidget {
  const _NetworkExtensionMessage({required this.controller});

  final AppController controller;

  @override
  Widget build(BuildContext context) => Semantics(
    container: true,
    liveRegion: true,
    child: Text(
      key: const ValueKey('settings-network-extension-message'),
      [
        context.tr(controller.networkExtensionMessage!),
        if (controller.networkExtensionLoginItemFailed)
          context.tr(
            'Le lancement à l’ouverture de session n’a pas pu être modifié.',
          ),
      ].join('\n'),
      style: TextStyle(
        color: controller.networkExtensionFailed
            ? Theme.of(context).colorScheme.error
            : Theme.of(context).colorScheme.onSurfaceVariant,
      ),
    ),
  );
}
