// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert' show utf8;
import 'dart:math' as math;

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart' show ScrollCacheExtent;
import 'package:flutter/services.dart';
import 'package:url_launcher/url_launcher.dart';

import 'app_controller.dart';
import 'app_exit.dart';
import 'app_theme.dart';
import 'brand_config.dart';
import 'core/location_directory.dart';
import 'core/models.dart';
import 'core/native_tunnel_errors.dart'
    show
        applicationLocationRequiredMessage,
        connectionCancelledBlockedMessage,
        otherAccountSessionMessage,
        reconnectsByItselfMessage,
        restartsOnDemandMessage,
        vpnConfigurationRequestMessage;
import 'core/platform_features.dart';
import 'core/split_tunnel.dart';
import 'core/traffic_statistics.dart';
import 'core/window_bridge.dart' show RuntimeReleaseStatus, WindowBridge;
import 'core/windows_update_controller.dart';
import 'country_flag_assets.dart';
import 'fuze_emblem.dart';
import 'l10n/app_localizations.dart';
import 'l10n/date_time_format.dart';
import 'l10n/location_names.dart';
import 'l10n/text_folding.dart' show foldForSearch;
import 'windows_update_panel.dart';

part 'settings_page.dart';
part 'connection_page.dart';
part 'devices_page.dart';
part 'locations_page.dart';
part 'diagnostics_panel.dart';
part 'account_subscription_panel.dart';

class AppShell extends StatefulWidget {
  const AppShell({super.key, required this.controller});

  final AppController controller;

  @override
  State<AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<AppShell> {
  _SignInRequest? get _signInRequest => _activeSignInRequests[controller];
  bool _authenticationGateScheduled = false;
  bool _resumeConnectionAfterSignIn = false;
  String? _dismissedUpdateVersion;
  final _scaffoldKey = GlobalKey<ScaffoldState>();
  Object? _locationSearchRequest;
  bool _openProtocolSettings = false;
  bool _routeIsCurrent = true;

  // Command on macOS, Control on Windows.
  late final _shortcuts = <ShortcutActivator, VoidCallback>{
    _shortcut(LogicalKeyboardKey.digit1): () =>
        _openSection(AppSection.connection),
    _shortcut(LogicalKeyboardKey.digit2): () =>
        _openSection(AppSection.locations),
    _shortcut(LogicalKeyboardKey.comma): _openSettings,
    _shortcut(LogicalKeyboardKey.keyF): _findLocation,
  };

  AppController get controller => widget.controller;

  @override
  void initState() {
    super.initState();
    controller.addListener(_handleControllerChanged);
    FocusManager.instance.addLateKeyEventHandler(_handleShortcut);
    if (PlatformFeatures.applicationMenu) {
      const WindowBridge().setOpenSettingsHandler(_openSettingsFromMenu);
    }
    _scheduleAuthenticationGate();
  }

  @override
  void didUpdateWidget(covariant AppShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != controller) {
      oldWidget.controller.removeListener(_handleControllerChanged);
      controller.addListener(_handleControllerChanged);
    }
    _scheduleAuthenticationGate();
  }

  @override
  void dispose() {
    controller.removeListener(_handleControllerChanged);
    FocusManager.instance.removeLateKeyEventHandler(_handleShortcut);
    if (PlatformFeatures.applicationMenu) {
      const WindowBridge().setOpenSettingsHandler(null);
    }
    super.dispose();
  }

  /// Runs once the focused control has left the key unused. Nothing inside
  /// the window needs the focus: a click on the sidebar gives it to nobody.
  KeyEventResult _handleShortcut(KeyEvent event) {
    // A dialog or an open menu keeps the keyboard to itself.
    if (!_routeIsCurrent) return KeyEventResult.ignored;
    for (final MapEntry(key: activator, value: action) in _shortcuts.entries) {
      if (activator.accepts(event, HardwareKeyboard.instance)) {
        action();
        return KeyEventResult.handled;
      }
    }
    return KeyEventResult.ignored;
  }

  void _openSection(AppSection section) {
    _scaffoldKey.currentState?.closeDrawer();
    controller.selectSection(section);
  }

  void _openSettings() => _openSection(AppSection.settings);

  /// A dialog leaves Cmd+, unused, and macOS then gives it to the menu.
  void _openSettingsFromMenu() {
    if (_routeIsCurrent) _openSettings();
  }

  void _handleControllerChanged() {
    if (controller.section != AppSection.settings) {
      _openProtocolSettings = false;
    }
    if (controller.section != AppSection.locations) {
      _locationSearchRequest = null;
    }
    _scheduleAuthenticationGate();
  }

  void _findLocation() {
    _locationSearchRequest = Object();
    _openSection(AppSection.locations);
  }

  bool get _needsAuthenticationGate =>
      mounted &&
      controller.isInitialized &&
      controller.profile == null &&
      !controller.savedSessionVerificationPending &&
      !controller.runtimeVerificationPending &&
      !controller.requiresExplicitDisconnect &&
      !controller.signInRequiresDisconnect &&
      !controller.runtimeOwnedByAnotherUser &&
      !controller.isConnectionBusy;

  void _scheduleAuthenticationGate() {
    if (!_needsAuthenticationGate) return;
    _resumeConnectionAfterSignIn |= controller
        .takeResumeConnectionAfterSignIn();
    if (_signInRequest case final request?) {
      request.merge(
        resumeConnection: _resumeConnectionAfterSignIn,
        authenticationRequired: true,
      );
      _resumeConnectionAfterSignIn = false;
      return;
    }
    if (_authenticationGateScheduled) return;
    _authenticationGateScheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      if (!mounted) return;
      // Disconnecting from the tray can make sign-in mandatory while
      // the outcome of an earlier device removal is still being read.
      if (_deviceRemovalNotices[controller] case final notice?) {
        await notice;
        if (!mounted) return;
      }
      // Mandatory sign-in cannot be dismissed: over the Quit dialog, it
      // would leave no way to quit.
      while (pendingAppExit(controller) != null) {
        await pendingAppExit(controller);
        if (!mounted) return;
      }
      _authenticationGateScheduled = false;
      if (!_needsAuthenticationGate) {
        if (_signInRequest == null) _resumeConnectionAfterSignIn = false;
        return;
      }
      await _openSignInDialog(authenticationRequired: true);
    });
  }

  Future<void> _openSignInDialog({
    bool resumeConnection = false,
    bool authenticationRequired = false,
  }) {
    if (!mounted) return Future.value();
    resumeConnection |= _resumeConnectionAfterSignIn;
    _resumeConnectionAfterSignIn = false;
    return _showSignInDialog(
      context,
      controller,
      resumeConnection: resumeConnection,
      authenticationRequired: authenticationRequired,
    ).whenComplete(() {
      if (mounted) _scheduleAuthenticationGate();
    });
  }

  @override
  Widget build(BuildContext context) {
    _routeIsCurrent = ModalRoute.isCurrentOf(context) ?? true;
    final shell = LayoutBuilder(
      builder: (context, constraints) {
        final textScale = MediaQuery.textScalerOf(context).scale(14) / 14;
        final desktop = constraints.maxWidth >= 1040 && textScale <= 1.35;
        // Keep the content under the same parents as the desktop sidebar
        // becomes a drawer. Page fields, focus and scroll offsets survive.
        return Scaffold(
          key: _scaffoldKey,
          appBar: desktop
              ? null
              : AppBar(
                  toolbarHeight: 64,
                  title: const _FuzeBrand(),
                  actions: [
                    IconButton(
                      tooltip: context.tr('Ouvrir l’aide'),
                      onPressed: () =>
                          controller.selectSection(AppSection.help),
                      icon: const Icon(Icons.help_outline),
                    ),
                    _AccountBlock(controller: controller, compact: true),
                    const SizedBox(width: 8),
                  ],
                ),
          drawer: desktop
              ? null
              : Drawer(
                  backgroundColor: AppTheme.brand,
                  child: _Sidebar(
                    controller: controller,
                    compact: false,
                    closeOnSelect: true,
                  ),
                ),
          body: SafeArea(
            child: Row(
              children: [
                if (desktop) _Sidebar(controller: controller, compact: false),
                Expanded(child: _body()),
              ],
            ),
          ),
        );
      },
    );
    return FocusTraversalGroup(child: shell);
  }

  Widget _body() => LayoutBuilder(
    builder: (context, constraints) => SingleChildScrollView(
      key: const ValueKey('shell-content-scroll'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _updateNotice(),
          _savedSessionNotice(),
          // Preserve each page's viewport and fixed controls. Large notices
          // scroll away instead of shrinking that viewport or overflowing.
          SizedBox(
            height: constraints.maxHeight,
            child: _Content(
              controller: controller,
              locationSearchRequest: _locationSearchRequest,
              openProtocolSettings: _openProtocolSettings,
              onChooseProtocol: () {
                _openProtocolSettings = true;
                controller.selectSection(AppSection.settings);
              },
            ),
          ),
        ],
      ),
    ),
  );

  Widget _savedSessionNotice() {
    if (!controller.savedSessionVerificationPending) {
      return const SizedBox.shrink();
    }
    return Padding(
      key: const ValueKey('saved-session-verification-notice'),
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.end,
        children: [
          _NoticeCard(
            icon: Icons.account_circle_outlined,
            title: 'Vérification du compte',
            message: [
              context.tr('Votre session est conservée. Réessayez sa vérification.'),
              if (controller.savedSessionVerificationErrorMessage
                  case final message?)
                context.tr(message),
            ].join('\n'),
            actionLabel: 'Réessayer',
            onAction: controller.canRetrySavedSessionVerification
                ? controller.retrySavedSessionVerification
                : null,
          ),
          if (controller.canClearCorruptSession)
            TextButton(
              key: const ValueKey('clear-corrupt-session'),
              onPressed: _confirmSessionReset,
              child: Text(context.tr('Effacer la session locale')),
            ),
        ],
      ),
    );
  }

  Future<void> _confirmSessionReset() async {
    final owner = controller;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        scrollable: true,
        title: Text(context.tr('Effacer la session locale')),
        content: Text(
          context.tr(
            'La session enregistrée est illisible. Effacer uniquement cette session et conserver vos clés VPN et vos réglages ?',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(context.tr('Annuler')),
          ),
          FilledButton(
            key: const ValueKey('confirm-clear-corrupt-session'),
            onPressed: () => Navigator.pop(context, true),
            child: Text(context.tr('Supprimer')),
          ),
        ],
      ),
    );
    if (confirmed == true && mounted && identical(owner, controller)) {
      await owner.clearCorruptSession();
    }
  }

  Widget _updateNotice() {
    final update = controller.updates;
    final version = update.release?.version.toString();
    if (version == null ||
        version == _dismissedUpdateVersion ||
        (update.status != WindowsUpdateStatus.available &&
            update.status != WindowsUpdateStatus.ready)) {
      return const SizedBox.shrink();
    }
    return Material(
      color: Theme.of(context).colorScheme.secondaryContainer,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
        child: Row(
          children: [
            Expanded(
              child: Text(context.tr('Une nouvelle version est disponible.')),
            ),
            TextButton(
              onPressed: () => _showUpdatesDialog(context, controller),
              child: Text(context.tr('Mises à jour')),
            ),
            IconButton(
              tooltip: context.tr('Plus tard'),
              onPressed: () =>
                  setState(() => _dismissedUpdateVersion = version),
              icon: const Icon(Icons.close),
            ),
          ],
        ),
      ),
    );
  }
}

class _FuzeBrand extends StatelessWidget {
  const _FuzeBrand({this.compact = false, this.onDark = false});

  final bool compact;
  final bool onDark;

  @override
  Widget build(BuildContext context) {
    final color = onDark
        ? AppTheme.ivory
        : Theme.of(context).colorScheme.onSurface;
    return Semantics(
      label: 'FuzeVPN',
      container: true,
      image: true,
      excludeSemantics: true,
      child: FittedBox(
        fit: BoxFit.scaleDown,
        alignment: AlignmentDirectional.centerStart,
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            FuzeEmblem(color: color),
            if (!compact) ...[
              const SizedBox(width: 8),
              Text(
                'FuzeVPN',
                textScaler: TextScaler.noScaling,
                style: Theme.of(context).textTheme.titleLarge?.copyWith(
                  color: color,
                  fontSize: 25,
                  letterSpacing: -0.9,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _Sidebar extends StatelessWidget {
  const _Sidebar({
    required this.controller,
    required this.compact,
    this.closeOnSelect = false,
  });

  final AppController controller;
  final bool compact;
  final bool closeOnSelect;

  void _select(BuildContext context, AppSection section) {
    controller.selectSection(section);
    // The drawer still takes presses while it closes: popping the navigator
    // again would remove the main page.
    if (closeOnSelect) Scaffold.of(context).closeDrawer();
  }

  @override
  Widget build(BuildContext context) => SizedBox(
    width: compact
        ? 80
        : closeOnSelect
        ? 280
        : 220,
    child: Material(
      color: AppTheme.brand,
      child: SafeArea(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: EdgeInsets.fromLTRB(compact ? 20 : 22, 26, 18, 20),
              child: _FuzeBrand(compact: compact, onDark: true),
            ),
            if (!compact)
              Padding(
                padding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
                child: Row(
                  children: [
                    Container(width: 20, height: 2, color: AppTheme.signal),
                    const SizedBox(width: 9),
                    Text(
                      PlatformFeatures.systemName.toUpperCase(),
                      style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: AppTheme.ivory.withValues(alpha: 0.6),
                        fontSize: 10,
                        letterSpacing: 1.5,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                ),
              ),
            Expanded(
              child: ListView(
                padding: const EdgeInsets.symmetric(horizontal: 12),
                children: [
                  _NavItem(
                    section: AppSection.connection,
                    label: 'Connexion',
                    icon: Icons.shield_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.connection),
                  ),
                  _NavItem(
                    section: AppSection.locations,
                    label: 'Emplacements',
                    icon: Icons.public_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.locations),
                  ),
                  _NavItem(
                    section: AppSection.devices,
                    label: 'Appareils',
                    icon: Icons.devices_other_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.devices),
                  ),
                  Padding(
                    padding: const EdgeInsets.symmetric(
                      vertical: 16,
                      horizontal: 12,
                    ),
                    child: Divider(
                      color: AppTheme.ivory.withValues(alpha: 0.12),
                    ),
                  ),
                  _NavItem(
                    section: AppSection.settings,
                    label: 'Réglages',
                    icon: Icons.tune_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.settings),
                  ),
                  _NavItem(
                    section: AppSection.help,
                    label: 'Diagnostic',
                    icon: Icons.help_outline,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.help),
                  ),
                ],
              ),
            ),
            Divider(color: AppTheme.ivory.withValues(alpha: 0.12)),
            // A node of its own: its name and its action would otherwise join
            // those of the whole window.
            Semantics(
              container: true,
              button: true,
              child: _AccountBlock(
                controller: controller,
                compact: compact,
                onDark: true,
              ),
            ),
          ],
        ),
      ),
    ),
  );
}

class _NavItem extends StatefulWidget {
  const _NavItem({
    required this.section,
    required this.label,
    required this.icon,
    required this.controller,
    required this.compact,
    this.onSelected,
  });

  final AppSection section;
  final String label;
  final IconData icon;
  final AppController controller;
  final bool compact;
  final VoidCallback? onSelected;

  @override
  State<_NavItem> createState() => _NavItemState();
}

class _NavItemState extends State<_NavItem> {
  bool _focused = false;
  AppSection get section => widget.section;
  String get label => widget.label;
  IconData get icon => widget.icon;
  AppController get controller => widget.controller;
  bool get compact => widget.compact;
  VoidCallback? get onSelected => widget.onSelected;

  @override
  Widget build(BuildContext context) {
    final displayLabel = context.tr(label);
    final selected = controller.section == section;
    final color = selected
        ? AppTheme.signal
        : AppTheme.ivory.withValues(alpha: 0.68);
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Tooltip(
        message: displayLabel,
        child: Semantics(
          button: true,
          selected: selected,
          child: Material(
            color: selected
                ? AppTheme.signal.withValues(alpha: 0.1)
                : Colors.transparent,
            borderRadius: BorderRadius.circular(6),
            child: InkWell(
              onTap: onSelected ?? () => controller.selectSection(section),
              onFocusChange: (focused) => setState(() => _focused = focused),
              focusColor: Colors.transparent,
              hoverColor: AppTheme.ivory.withValues(alpha: 0.05),
              borderRadius: BorderRadius.circular(6),
              child: Container(
                constraints: const BoxConstraints(minHeight: 46),
                padding: EdgeInsets.symmetric(
                  horizontal: compact ? 16 : 14,
                  vertical: 13,
                ),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(
                    width: 2,
                    color: _focused
                        ? AppTheme.signal
                        : selected
                        ? AppTheme.signal.withValues(alpha: 0.22)
                        : Colors.transparent,
                  ),
                ),
                child: Row(
                  mainAxisAlignment: compact
                      ? MainAxisAlignment.center
                      : MainAxisAlignment.start,
                  children: [
                    Icon(icon, color: color, size: 21),
                    if (!compact) ...[
                      const SizedBox(width: 12),
                      Expanded(
                        child: Text(
                          displayLabel,
                          style: Theme.of(context).textTheme.labelLarge
                              ?.copyWith(
                                color: color,
                                fontWeight: selected
                                    ? FontWeight.w700
                                    : FontWeight.w500,
                              ),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _AccountBlock extends StatefulWidget {
  const _AccountBlock({
    required this.controller,
    required this.compact,
    this.onDark = false,
  });

  final AppController controller;
  final bool compact;
  final bool onDark;

  @override
  State<_AccountBlock> createState() => _AccountBlockState();
}

class _AccountBlockState extends State<_AccountBlock> {
  bool _focused = false;
  AppController get controller => widget.controller;
  bool get compact => widget.compact;
  bool get onDark => widget.onDark;

  @override
  Widget build(BuildContext context) {
    final signedIn = controller.profile != null;
    final theme = Theme.of(context);
    final foreground = onDark ? AppTheme.ivory : theme.colorScheme.onSurface;
    final sessionPending = controller.savedSessionVerificationPending;
    final label = signedIn
        ? (controller.profile!.firstName.isNotEmpty
              ? controller.profile!.firstName
              : controller.profile!.email)
        : context.tr(
            sessionPending ? 'Vérification du compte' : 'Compte non connecté',
          );
    final avatar = Container(
      width: 36,
      height: 36,
      decoration: BoxDecoration(
        color: onDark
            ? AppTheme.signal.withValues(alpha: 0.12)
            : theme.colorScheme.primaryContainer,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Icon(
        signedIn || sessionPending ? Icons.person_outline : Icons.login,
        color: onDark ? AppTheme.signal : theme.colorScheme.onPrimaryContainer,
        size: 20,
      ),
    );
    if (compact) {
      return IconButton(
        tooltip: context.tr('Mon compte'),
        onPressed: () => _openAccountDestination(context, controller),
        icon: avatar,
      );
    }
    return Padding(
      padding: const EdgeInsets.all(12),
      child: Tooltip(
        message: context.tr('Mon compte'),
        child: Material(
          color: onDark
              ? AppTheme.ivory.withValues(alpha: 0.04)
              : theme.colorScheme.surface,
          borderRadius: BorderRadius.circular(6),
          child: InkWell(
            borderRadius: BorderRadius.circular(6),
            onFocusChange: (focused) => setState(() => _focused = focused),
            focusColor: Colors.transparent,
            hoverColor: onDark ? AppTheme.ivory.withValues(alpha: 0.05) : null,
            onTap: () => _openAccountDestination(context, controller),
            child: Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(6),
                border: Border.all(
                  width: 2,
                  color: _focused
                      ? (onDark ? AppTheme.signal : theme.colorScheme.primary)
                      : Colors.transparent,
                ),
              ),
              child: Row(
                children: [
                  avatar,
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          label,
                          // Status labels wrap; a name or email stays on one.
                          maxLines: signedIn ? 1 : 2,
                          overflow: TextOverflow.ellipsis,
                          style: theme.textTheme.labelLarge?.copyWith(
                            color: foreground,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          context.tr(
                            signedIn
                                ? 'Mon compte'
                                : sessionPending
                                ? 'Réessayer'
                                : controller.signInRequiresDisconnect
                                ? 'Mon compte'
                                : 'Se connecter',
                          ),
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: foreground.withValues(alpha: 0.58),
                          ),
                        ),
                      ],
                    ),
                  ),
                  Icon(
                    Icons.chevron_right,
                    size: 16,
                    color: foreground.withValues(alpha: 0.45),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _Content extends StatelessWidget {
  const _Content({
    required this.controller,
    required this.locationSearchRequest,
    required this.openProtocolSettings,
    required this.onChooseProtocol,
  });

  final AppController controller;
  final Object? locationSearchRequest;
  final bool openProtocolSettings;
  final VoidCallback onChooseProtocol;

  @override
  Widget build(BuildContext context) => AnimatedSwitcher(
    duration: MediaQuery.disableAnimationsOf(context)
        ? Duration.zero
        : const Duration(milliseconds: 180),
    child: switch (controller.section) {
      AppSection.connection => _ConnectionPage(
        key: const ValueKey('connection'),
        controller: controller,
      ),
      AppSection.locations => _LocationsPage(
        key: const ValueKey('locations'),
        controller: controller,
        searchRequest: locationSearchRequest,
        onChooseProtocol: onChooseProtocol,
      ),
      AppSection.devices => DevicesPage(
        key: const ValueKey('devices'),
        controller: controller,
      ),
      AppSection.settings => _SettingsPage(
        key: const ValueKey('settings'),
        controller: controller,
        openProtocolSettings: openProtocolSettings,
      ),
      AppSection.help => _DiagnosticsPage(
        key: const ValueKey('help'),
        controller: controller,
      ),
    },
  );
}

class _PageLayout extends StatelessWidget {
  const _PageLayout({
    required this.title,
    required this.subtitle,
    required this.child,
    this.action,
    this.notice,
    this.scrollController,
    this.trailingSliver,
    this.semanticChildCount,
    this.maxWidth = 1040,
    this.centerContent = false,
  });

  final String title;
  final String? subtitle;
  final Widget child;
  final Widget? action;
  final Widget? notice;
  final ScrollController? scrollController;
  final Widget? trailingSliver;
  final int? semanticChildCount;
  final double maxWidth;
  final bool centerContent;

  @override
  Widget build(BuildContext context) => SafeArea(
    child: LayoutBuilder(
      builder: (context, constraints) {
        final inset = constraints.maxWidth >= 760 ? 24.0 : 16.0;
        final content = Column(
          mainAxisAlignment: centerContent
              ? MainAxisAlignment.center
              : MainAxisAlignment.start,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _PageHeading(title: title, subtitle: subtitle, action: action),
            const SizedBox(height: 20),
            if (notice != null) ...[notice!, const SizedBox(height: 12)],
            child,
          ],
        );
        if (trailingSliver case final sliver?) {
          final side = math.max(inset, (constraints.maxWidth - maxWidth) / 2);
          return CustomScrollView(
            controller: scrollController,
            semanticChildCount: semanticChildCount,
            // Keep the first rows reachable by Tab even when the heading
            // and filters fill a short window.
            scrollCacheExtent: const ScrollCacheExtent.pixels(640),
            slivers: [
              SliverPadding(
                padding: EdgeInsets.fromLTRB(side, inset, side, 0),
                sliver: SliverToBoxAdapter(child: content),
              ),
              SliverPadding(
                padding: EdgeInsets.fromLTRB(side, 0, side, inset),
                sliver: sliver,
              ),
            ],
          );
        }
        return SingleChildScrollView(
          controller: scrollController,
          padding: EdgeInsets.all(inset),
          child: Center(
            child: ConstrainedBox(
              constraints: BoxConstraints(
                maxWidth: maxWidth,
                minHeight: math.max(0, constraints.maxHeight - 2 * inset),
              ),
              child: content,
            ),
          ),
        );
      },
    ),
  );
}

/// Page title behind the signal accent bar, shared by every page. [action]
/// sits beside the title when it fits and below it otherwise.
class _PageHeading extends StatelessWidget {
  const _PageHeading({required this.title, this.subtitle, this.action});

  final String title;
  final String? subtitle;
  final Widget? action;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final heading = Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 3,
            height: 36,
            margin: const EdgeInsetsDirectional.only(end: 16, top: 2),
            color: AppTheme.signal,
          ),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  context.tr(title),
                  style: Theme.of(context).textTheme.headlineMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                    letterSpacing: AppTheme.tracking(context, -0.8),
                  ),
                ),
                if (subtitle != null) ...[
                  const SizedBox(height: 4),
                  Text(
                    context.tr(subtitle!),
                    style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                      color: Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      );
      if (action == null) return heading;
      final inline =
          constraints.maxWidth >=
          (action is IconButton ? 360 : 640) *
              math.max(1, MediaQuery.textScalerOf(context).scale(14) / 14);
      return inline
          ? Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Expanded(child: heading),
                const SizedBox(width: 24),
                action!,
              ],
            )
          : Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [heading, const SizedBox(height: 12), action!],
            );
    },
  );
}

/// A focused button must identify its target independently of the row title.
class _TargetIconButton extends StatelessWidget {
  const _TargetIconButton({
    required this.action,
    required this.target,
    required this.icon,
    required this.onPressed,
    this.color,
  });

  final String action;
  final String target;
  final IconData icon;
  final VoidCallback onPressed;
  final Color? color;

  @override
  Widget build(BuildContext context) => Tooltip(
    message: action,
    excludeFromSemantics: true,
    child: IconButton(
      icon: Icon(
        icon,
        color: color,
        semanticLabel: context
            .tr('{label} : {value}')
            .replaceAll('{label}', action)
            .replaceAll('{value}', target),
      ),
      onPressed: onPressed,
    ),
  );
}

class _LocationRow extends StatelessWidget {
  const _LocationRow({
    super.key,
    required this.location,
    required this.name,
    this.title,
    this.unavailableReason,
    required this.selected,
    required this.favorite,
    required this.recent,
    required this.onTap,
    required this.onToggleFavorite,
  });

  final Location location;
  final LocationName name;
  String get _displayName => name.title;
  String _description(BuildContext context) =>
      name.description(AppLocalizations.of(context).strings);
  final String? title;
  final String? unavailableReason;
  final bool selected;
  final bool favorite;
  final bool recent;
  final VoidCallback? onTap;
  final VoidCallback onToggleFavorite;

  // The label says everything the texts of the row show: they are left out, so
  // that nothing is read twice.
  @override
  Widget build(BuildContext context) => Semantics(
    button: true,
    enabled: onTap != null,
    selected: selected,
    label:
        '${_description(context)}${location.p2pAllowed ? ', ${context.tr('P2P autorisé')}' : ''}${favorite ? ', ${context.tr('Favori')}' : ''}${recent ? ', ${context.tr('Récent')}' : ''}${selected ? ', ${context.tr('Sélectionné')}' : ''}${unavailableReason == null ? '' : ', $unavailableReason'}',
    child: LayoutBuilder(
      builder: (context, constraints) {
        final showRecent =
            recent &&
            constraints.maxWidth >=
                520 *
                    math.max(
                      1,
                      MediaQuery.textScalerOf(context).scale(14) / 14,
                    );
        return Material(
          color: selected
              ? Theme.of(context).colorScheme.primaryContainer
              : Colors.transparent,
          // Same selection marking as the country and city rows.
          child: DecoratedBox(
            decoration: BoxDecoration(
              border: BorderDirectional(
                start: BorderSide(
                  color: selected ? AppTheme.signal : Colors.transparent,
                  width: 3,
                ),
              ),
            ),
            child: InkWell(
              onTap: onTap,
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 15,
                ),
                child: Row(
                  children: [
                    ExcludeSemantics(
                      child: _CountryFlag(
                        countryCode: location.countryCode,
                        width: 36,
                        height: 24,
                      ),
                    ),
                    const SizedBox(width: 14),
                    Expanded(
                      child: ExcludeSemantics(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              title ?? _displayName,
                              style: Theme.of(context).textTheme.titleMedium
                                  ?.copyWith(
                                    fontWeight: FontWeight.w700,
                                    fontSize: 15,
                                    color: unavailableReason == null
                                        ? null
                                        : Theme.of(context)
                                              .colorScheme
                                              .onSurfaceVariant,
                                  ),
                            ),
                            const SizedBox(height: 3),
                            for (final detail in [
                              if (unavailableReason == null || name.shared)
                                title == null
                                    ? '${location.city} · ${_countryName(context, location.countryCode)}'
                                    : _displayName,
                              ?unavailableReason,
                            ])
                              Text(
                                detail,
                                style: TextStyle(
                                  color: Theme.of(context)
                                      .colorScheme
                                      .onSurfaceVariant,
                                ),
                              ),
                          ],
                        ),
                      ),
                    ),
                    if (location.p2pAllowed)
                      const Padding(
                        padding: EdgeInsetsDirectional.only(start: 8, end: 8),
                        child: _P2pBadge(),
                      ),
                    if (showRecent)
                      Padding(
                        padding: const EdgeInsetsDirectional.only(end: 8),
                        child: ExcludeSemantics(
                          child: _LocationTag(
                            icon: Icons.history,
                            label: context.tr('Récent'),
                          ),
                        ),
                      ),
                    _TargetIconButton(
                      action: context.tr(
                        favorite
                            ? 'Retirer des favoris'
                            : 'Ajouter aux favoris',
                      ),
                      target: name.label(AppLocalizations.of(context).strings),
                      onPressed: onToggleFavorite,
                      icon: favorite ? Icons.star : Icons.star_border,
                      color: favorite
                          ? AppTheme.warningFor(context)
                          : Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                    if (selected) ...[
                      const SizedBox(width: 4),
                      Icon(
                        Icons.check_circle,
                        color: Theme.of(context).colorScheme.onPrimaryContainer,
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        );
      },
    ),
  );
}

class _LocationTag extends StatelessWidget {
  const _LocationTag({required this.icon, required this.label});

  final IconData icon;
  final String label;

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Icon(icon, size: 14, color: Theme.of(context).colorScheme.primary),
      const SizedBox(width: 4),
      Text(
        label,
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
          color: Theme.of(context).colorScheme.primary,
          fontWeight: FontWeight.w600,
        ),
      ),
    ],
  );
}

/// Gold outline marking a server where P2P (torrent) traffic is allowed. The
/// row's semantic label already says so; the tooltip explains it on hover.
class _P2pBadge extends StatelessWidget {
  const _P2pBadge();

  @override
  Widget build(BuildContext context) {
    final gold = AppTheme.premiumFor(context);
    return Tooltip(
      message: context.tr('P2P autorisé'),
      excludeFromSemantics: true,
      child: ExcludeSemantics(
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
          decoration: BoxDecoration(
            color: gold.withValues(alpha: 0.08),
            border: Border.all(color: gold, width: 1.2),
            borderRadius: BorderRadius.circular(4),
          ),
          child: Text(
            'P2P',
            style: Theme.of(context).textTheme.labelSmall?.copyWith(
              color: gold,
              fontWeight: FontWeight.w800,
              letterSpacing: AppTheme.tracking(context, 0.6),
            ),
          ),
        ),
      ),
    );
  }
}

/// A context for the rest of an action the user confirms in a dialog. The page
/// or the bar that opened it can be replaced meanwhile (the menu bar changes
/// the page, a resize moves the account button): the action must not be lost
/// with it.
BuildContext _lastingContext(BuildContext context) =>
    Navigator.of(context, rootNavigator: true).context;

Future<void> _requestLocationChange(
  BuildContext pageContext,
  AppController controller,
  Location target,
) async {
  if (controller.isConnectionBusy) return;
  final context = _lastingContext(pageContext);
  var preparation = await controller.prepareLocationChange(target);
  if (!context.mounted) return;
  if (preparation == LocationChangePreparation.confirmationRequired) {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        scrollable: true,
        title: Text(context.tr('Changer de serveur ?')),
        content: Text(
          context.tr(
            'Souhaitez-vous vraiment changer de serveur ? Votre connexion VPN sera interrompue pendant le changement, puis rétablie automatiquement.',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(context.tr('Annuler')),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(context.tr('Changer de serveur')),
          ),
        ],
      ),
    );
    if (confirmed != true) {
      controller.dismissLocationDialog(target);
      return;
    }
    preparation = await controller.confirmLocationChange(target);
    if (!context.mounted) return;
  }
  switch (preparation) {
    case LocationChangePreparation.selectedLocally:
      await controller.retrySelectedLocationWhileBlocked(target);
      return;
    case LocationChangePreparation.selectedForLater:
    case LocationChangePreparation.alreadyOnTarget:
    case LocationChangePreparation.saveFailed:
      return;
    case LocationChangePreparation.signInRequired:
      if (controller.signInKeepsVpn) {
        await _showSignInDialog(context, controller);
      } else {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              context.tr(
                'Déconnectez le VPN avant de vous connecter à votre compte.',
              ),
            ),
          ),
        );
      }
      return;
    case LocationChangePreparation.unavailable:
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            context.tr('Impossible de vérifier cet appareil pour le moment.'),
          ),
        ),
      );
      return;
    case LocationChangePreparation.migrationInProgress:
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            context.tr('Un changement de serveur est déjà en cours.'),
          ),
        ),
      );
      return;
    case LocationChangePreparation.confirmationRequired:
      // The confirmed change ran, or a stop came before it.
      return;
  }
}

Future<void> _showUpdatesDialog(
  BuildContext context,
  AppController controller,
) => !PlatformFeatures.inAppUpdates
    ? _showReleasesDialog(context)
    : showDialog<void>(
        context: context,
        builder: (dialogContext) => AnimatedBuilder(
          animation: controller,
          builder: (context, _) => AlertDialog(
            scrollable: true,
            contentPadding: const EdgeInsets.all(8),
            content: SizedBox(
              width: 500,
              child: WindowsUpdatePanel(
                controller: controller.updates,
                canInstall: controller.canInstallUpdate,
                installationError: controller.updateInstallationError,
                onInstall: controller.installPreparedUpdate,
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(dialogContext),
                child: Text(context.tr('Fermer')),
              ),
            ],
          ),
        ),
      );

/// macOS has no in-app updater: every "Updates" entry point explains where
/// releases are published and opens that page.
Future<void> _showReleasesDialog(BuildContext context) => showDialog<void>(
  context: context,
  builder: (dialogContext) => AlertDialog(
    key: const ValueKey('macos-releases-dialog'),
    scrollable: true,
    icon: const Icon(Icons.system_update_alt),
    title: Text(dialogContext.tr('Mises à jour')),
    content: Text(
      [
        'Les mises à jour de FuzeVPN pour macOS sont publiées sur la page des versions.',
        // Replaced under a running session, the extension stops and the
        // traffic can pass outside the VPN until the new one runs.
        'Avant de remplacer FuzeVPN dans le dossier Applications, déconnectez le VPN et quittez l’application.',
      ].map(dialogContext.tr).join('\n\n'),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(dialogContext),
        child: Text(dialogContext.tr('Fermer')),
      ),
      FilledButton.icon(
        key: const ValueKey('macos-releases-open'),
        onPressed: () {
          Navigator.pop(dialogContext);
          unawaited(_openWebsite(context, BrandConfig.macOSReleases));
        },
        icon: const Icon(Icons.open_in_new, size: 18),
        label: Text(dialogContext.tr('Mises à jour')),
      ),
    ],
  ),
);

class _NoticeCard extends StatelessWidget {
  const _NoticeCard({
    super.key,
    required this.icon,
    required this.title,
    required this.message,
    this.detail,
    this.actionLabel,
    this.onAction,
  });

  final IconData icon;
  final String title;
  final String message;

  /// Already translated text shown under [message].
  final String? detail;
  final String? actionLabel;
  final VoidCallback? onAction;

  @override
  Widget build(BuildContext context) => Semantics(
    liveRegion: true,
    child: Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: LayoutBuilder(
          builder: (context, constraints) {
            final inlineAction =
                constraints.maxWidth >=
                660 *
                    math.max(
                      1,
                      MediaQuery.textScalerOf(context).scale(14) / 14,
                    );
            final action = onAction == null
                ? null
                : OutlinedButton(
                    onPressed: onAction,
                    child: Text(context.tr(actionLabel!)),
                  );
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(
                  icon,
                  size: 22,
                  color: Theme.of(context).colorScheme.primary,
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        context.tr(title),
                        style: const TextStyle(fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        context.tr(message),
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                        ),
                      ),
                      if (detail != null) ...[
                        const SizedBox(height: 8),
                        Text(
                          detail!,
                          key: const ValueKey('notice-card-detail'),
                        ),
                      ],
                      if (action != null && !inlineAction) ...[
                        const SizedBox(height: 8),
                        action,
                      ],
                    ],
                  ),
                ),
                if (action != null && inlineAction) ...[
                  const SizedBox(width: 16),
                  action,
                ],
              ],
            );
          },
        ),
      ),
    ),
  );
}

const _webBlockedMessage =
    'Internet est bloqué par le kill switch. Déconnectez d’abord le VPN pour ouvrir la page Web.';
const _emailBlockedMessage =
    'Internet est bloqué par le kill switch. Déconnectez d’abord le VPN pour ouvrir l’e-mail.';

class _DeviceEnrollmentIssueCard extends StatelessWidget {
  const _DeviceEnrollmentIssueCard({
    required this.controller,
    required this.issue,
  });

  final AppController controller;
  final DeviceEnrollmentIssue issue;

  @override
  Widget build(BuildContext context) {
    // Toggling from a retained kill switch would only disconnect. Hide the
    // retry instead when the controller cannot honour it.
    final VoidCallback? retry = controller.canRetryConnection
        ? controller.retryConnection
        : null;
    // A profile kept for another key or an expired certificate: a renewal
    // (new key) replaces it.
    final VoidCallback? renew = controller.canRenewOpenVpnProfile
        ? controller.renewOpenVpnProfile
        : null;
    // The server refuses to renew a revoked profile: a new key replaces it.
    final VoidCallback? replace = controller.canRenewOpenVpnProfile
        ? controller.replaceRevokedOpenVpnProfile
        : null;
    final (String, VoidCallback?) action = switch (issue.kind) {
      DeviceEnrollmentIssueKind.sessionExpired => (
        'Se connecter',
        controller.signInRequiresDisconnect
            ? null
            : () => _showSignInDialog(context, controller),
      ),
      // The Web confirmation page needs the link from the e-mail itself, so
      // the app sends a new one with its own session instead.
      DeviceEnrollmentIssueKind.emailVerificationRequired => (
        'Renvoyer l’e-mail',
        controller.resendVerificationEmail,
      ),
      DeviceEnrollmentIssueKind.subscriptionRequired => (
        'Mon compte',
        () => _openAccountDestination(context, controller),
      ),
      DeviceEnrollmentIssueKind.deviceLimit => (
        'Gérer mes appareils',
        () => controller.selectSection(AppSection.devices),
      ),
      DeviceEnrollmentIssueKind.deviceExists => (
        'Gérer sur le Web',
        () => _openWebsite(context, BrandConfig.portalDashboard),
      ),
      DeviceEnrollmentIssueKind.deviceIdentityRevoked => (
        'Créer une nouvelle identité',
        () => _confirmIdentityReset(context, controller),
      ),
      DeviceEnrollmentIssueKind.localIdentityUnavailable => (
        'Créer une nouvelle identité',
        () => _confirmIdentityReset(
          context,
          controller,
          replaceCurrentDevice: true,
        ),
      ),
      DeviceEnrollmentIssueKind.openVpnProfileExists => (
        'Renouveler le profil',
        renew,
      ),
      DeviceEnrollmentIssueKind.openVpnProfileRevoked => (
        'Renouveler le profil',
        replace,
      ),
      DeviceEnrollmentIssueKind.openVpnOperationPending => ('Réessayer', retry),
      DeviceEnrollmentIssueKind.openVpnSignerUnavailable => (
        'Voir les réglages',
        () => controller.selectSection(AppSection.settings),
      ),
      DeviceEnrollmentIssueKind.nodeUnavailable => (
        'Voir les options',
        () => _showNodeUnavailableDialog(context, controller),
      ),
      DeviceEnrollmentIssueKind.serverFull ||
      DeviceEnrollmentIssueKind.capacityUnavailable => (
        'Choisir un emplacement',
        () => controller.selectSection(AppSection.locations),
      ),
      DeviceEnrollmentIssueKind.rateLimited => ('Réessayer', retry),
      DeviceEnrollmentIssueKind.unknown => ('Réessayer', retry),
    };
    final byEmail =
        issue.kind == DeviceEnrollmentIssueKind.emailVerificationRequired;
    final notice = byEmail ? controller.verificationEmailNotice : null;
    final blocked =
        controller.vpnStatus == VpnStatus.blocked &&
        AppController.webStepIssues.contains(issue.kind);
    final details = [
      if (issue.kind == DeviceEnrollmentIssueKind.sessionExpired &&
          controller.signInRequiresDisconnect)
        context.tr(
          'Déconnectez le VPN avant de vous connecter à votre compte.',
        ),
      if (notice != null)
        context
            .tr(notice)
            .replaceAll(
              '{seconds}',
              '${controller.verificationEmailRetryAfterSeconds ?? ''}',
            ),
      if (blocked)
        context.tr(byEmail ? _emailBlockedMessage : _webBlockedMessage),
    ];
    return _NoticeCard(
      icon: Icons.info_outline,
      title: issue.title,
      message: issue.message,
      detail: details.isEmpty ? null : details.join(' '),
      actionLabel: action.$1,
      onAction: action.$2,
    );
  }
}

class _ConnectionState {
  const _ConnectionState({
    required this.label,
    required this.description,
    required this.icon,
    required this.color,
  });

  final String label;
  final String description;
  final IconData icon;
  final Color color;
}

_ConnectionState _connectionState(
  AppController controller,
  BuildContext context,
) => switch (controller.vpnStatus) {
  // Nothing tells which part of the traffic the settings of that account send
  // through its VPN: no protection is promised.
  VpnStatus.connected when controller.usesAnotherAccountsVpn =>
    _ConnectionState(
      label: context.tr('VPN connecté'),
      description: context.tr(otherAccountSessionMessage),
      icon: Icons.info_outline,
      color: Theme.of(context).colorScheme.onSurface,
    ),
  VpnStatus.connected when controller.tunnelScopeUnknown => _ConnectionState(
    label: context.tr('VPN connecté'),
    description: context.tr('Portée de la protection inconnue'),
    icon: Icons.info_outline,
    color: Theme.of(context).colorScheme.onSurface,
  ),
  VpnStatus.connected when controller.tunnelHasExceptions => _ConnectionState(
    label: context.tr('Protection partielle'),
    description: context.tr(controller.partialTunnelDescription),
    icon: Icons.lock_outline,
    color: AppTheme.successFor(context),
  ),
  VpnStatus.connected => _ConnectionState(
    label: context.tr('Protégé'),
    description: context.tr('Votre connexion est protégée par FuzeVPN.'),
    icon: Icons.lock_outline,
    color: AppTheme.successFor(context),
  ),
  VpnStatus.connecting => _ConnectionState(
    label: context.tr('Connexion en cours'),
    description: context.tr('Nous établissons une connexion sécurisée.'),
    icon: Icons.sync,
    color: Theme.of(context).colorScheme.onSurface,
  ),
  VpnStatus.preparing => _ConnectionState(
    label: context.tr('Préparation de la connexion'),
    description: context.tr('Nous préparons votre connexion sécurisée.'),
    icon: Icons.sync,
    color: Theme.of(context).colorScheme.onSurface,
  ),
  VpnStatus.disconnecting => _ConnectionState(
    label: context.tr('Déconnexion en cours'),
    description: context.tr('Nous arrêtons le tunnel VPN en toute sécurité.'),
    icon: Icons.sync,
    color: Theme.of(context).colorScheme.onSurface,
  ),
  VpnStatus.blocked => _ConnectionState(
    label: context.tr('Trafic bloqué'),
    description: context.tr('Internet est bloqué par les protections du VPN.'),
    icon: Icons.gpp_maybe_outlined,
    color: AppTheme.warningFor(context),
  ),
  VpnStatus.error when controller.retainedProtectionIsPartial =>
    _ConnectionState(
      label: context.tr('Protection partielle'),
      description: context.tr(
        'Le VPN est interrompu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.',
      ),
      icon: Icons.gpp_maybe_outlined,
      color: AppTheme.warningFor(context),
    ),
  VpnStatus.error => _ConnectionState(
    label: context.tr('Connexion impossible'),
    description: context.tr(
      'La connexion nécessite votre attention. Consultez le diagnostic.',
    ),
    icon: Icons.error_outline,
    color: Theme.of(context).colorScheme.error,
  ),
  VpnStatus.disconnected => _ConnectionState(
    label: context.tr('Non protégé'),
    description: context.tr(
      'Votre trafic utilise actuellement votre connexion Internet normale.',
    ),
    icon: Icons.shield_outlined,
    color: Theme.of(context).colorScheme.onSurface,
  ),
};

String _formatDuration(Duration value) {
  final hours = value.inHours;
  final minutes = value.inMinutes.remainder(60).toString().padLeft(2, '0');
  final seconds = value.inSeconds.remainder(60).toString().padLeft(2, '0');
  return hours > 0 ? '$hours:$minutes:$seconds' : '$minutes:$seconds';
}

class _CountryFlag extends StatelessWidget {
  const _CountryFlag({
    required this.countryCode,
    required this.width,
    required this.height,
  });

  final String countryCode;
  final double width;
  final double height;

  @override
  Widget build(BuildContext context) {
    final normalizedCode = countryCode.trim().toUpperCase();
    final isIsoCode = _isIsoCountryCode(normalizedCode);
    // Decided synchronously: a country published by the API after this build
    // shows its bundled flag at once, without waiting for an asset lookup.
    final flagAsset = isIsoCode ? countryFlagAsset(normalizedCode) : null;

    return Semantics(
      key: ValueKey('country-flag-$normalizedCode'),
      label: flagAsset != null
          ? context
                .tr('Drapeau : {country}')
                .replaceAll('{country}', _countryName(context, normalizedCode))
          : _countryName(context, normalizedCode),
      child: Container(
        width: width,
        height: height,
        clipBehavior: Clip.antiAlias,
        decoration: BoxDecoration(
          color: Theme.of(context).colorScheme.surfaceContainerHighest,
          borderRadius: BorderRadius.circular(4),
          border: Border.all(color: Theme.of(context).dividerColor),
        ),
        child: !isIsoCode
            ? Icon(
                Icons.flag_outlined,
                size: height * 0.75,
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              )
            : flagAsset == null
            ? _CountryCodeBadge(normalizedCode)
            : Image.asset(
                flagAsset,
                fit: BoxFit.cover,
                filterQuality: FilterQuality.medium,
                cacheWidth: _flagCacheWidth(context, width, height),
                // The enclosing Semantics node already names the flag.
                excludeFromSemantics: true,
                errorBuilder: (context, error, stackTrace) =>
                    _CountryCodeBadge(normalizedCode),
              ),
      ),
    );
  }
}

bool _isIsoCountryCode(String code) {
  if (code.length != 2) return false;
  final units = code.codeUnits;
  return !units.any((unit) => unit < 0x41 || unit > 0x5A);
}

/// Decoded width, in physical pixels, of a flag shown in a [width] by
/// [height] box, so that a long list does not keep full-size bitmaps. Null
/// keeps the image at its own width.
///
/// The displayed width times the device pixel ratio is not enough on its own:
/// - [BoxFit.cover] scales a flag wider than the box up to the box height. A
///   third of the bundled flags are 2:1, so the box width alone would decode
///   them too small and stretch them; twice the height covers them.
/// - Decoding straight to a much smaller size drops source pixels and leaves
///   jagged stripes at 24 by 16. Halving at most stays clean; the rest of the
///   reduction is left to [FilterQuality.medium] when the flag is painted.
int? _flagCacheWidth(BuildContext context, double width, double height) {
  final displayedWidth =
      (math.max(width, height * 2) * MediaQuery.devicePixelRatioOf(context))
          .ceil();
  // Never enlarge while decoding.
  if (displayedWidth >= countryFlagImageWidth) return null;
  return math.max(displayedWidth, countryFlagImageWidth ~/ 2);
}

/// The ISO code on a neutral background, for a code without a bundled flag.
class _CountryCodeBadge extends StatelessWidget {
  const _CountryCodeBadge(this.countryCode);

  final String countryCode;

  @override
  Widget build(BuildContext context) => CustomPaint(
    painter: _CountryCodeBadgePainter(countryCode),
    child: const SizedBox.expand(),
  );
}

class _CountryCodeBadgePainter extends CustomPainter {
  const _CountryCodeBadgePainter(this.countryCode);

  final String countryCode;

  @override
  void paint(Canvas canvas, Size size) =>
      _genericFlag(canvas, size, countryCode);

  @override
  bool shouldRepaint(covariant _CountryCodeBadgePainter oldDelegate) =>
      oldDelegate.countryCode != countryCode;
}

void _genericFlag(Canvas canvas, Size size, String code) {
  // An ISO badge is honest when no flag image is bundled for the code or the
  // bundled image cannot be read. Never invent a national flag from hashed
  // colors.
  canvas.drawRect(Offset.zero & size, Paint()..color = const Color(0xffe4e7ea));
  final painter = TextPainter(
    text: TextSpan(
      text: code,
      style: TextStyle(
        color: const Color(0xff101820),
        fontSize: size.height * .60,
        fontFamily: 'Segoe UI',
        fontWeight: FontWeight.w700,
      ),
    ),
    textDirection: TextDirection.ltr,
    maxLines: 1,
  )..layout(maxWidth: size.width);
  painter.paint(
    canvas,
    Offset(
      (size.width - painter.width) / 2,
      (size.height - painter.height) / 2,
    ),
  );
  painter.dispose();
}

String _countryName(BuildContext context, String code) =>
    AppLocalizations.of(context).strings.countryName(code);

/// An account refresh can expire the session even after the account panel
/// closes. Retire only this profile's dialog, keeping any new sign-in route.
Future<T?> _showProfileDialog<T>({
  required BuildContext context,
  required AppController controller,
  required String? userId,
  required WidgetBuilder builder,
  bool barrierDismissible = true,
}) async {
  if (controller.profile?.userId != userId) return null;
  final navigator = Navigator.of(context, rootNavigator: true);
  final route = DialogRoute<T>(
    context: context,
    barrierDismissible: barrierDismissible,
    themes: InheritedTheme.capture(from: context, to: navigator.context),
    traversalEdgeBehavior: TraversalEdgeBehavior.closedLoop,
    builder: builder,
  );
  var expired = false;
  void checkProfile() {
    if (expired || controller.profile?.userId == userId) return;
    expired = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (navigator.mounted && route.isActive) navigator.removeRoute(route);
    });
  }

  controller.addListener(checkProfile);
  try {
    final result = await navigator.push<T>(route);
    return expired ? null : result;
  } finally {
    controller.removeListener(checkProfile);
  }
}

Future<void> _openAccountDestination(
  BuildContext openerContext,
  AppController controller,
) async {
  final context = _lastingContext(openerContext);
  final profile = controller.profile;
  if (controller.savedSessionVerificationPending) {
    await controller.retrySavedSessionVerification();
    return;
  }
  if (profile == null) {
    await _showSignInDialog(context, controller, fromAccount: true);
    return;
  }
  final action = await _showProfileDialog<String>(
    context: context,
    controller: controller,
    userId: profile.userId,
    builder: (dialogContext) => _AccountDialog(
      controller: controller,
      userId: profile.userId,
      email: profile.email,
    ),
  );
  if (!context.mounted) return;
  if (action == 'quit') {
    await requestAppExit(context, controller);
  } else if (action == 'forgetDevice') {
    await _forgetThisDevice(context, controller, profile.userId);
  } else if (action == 'signOut') {
    if (controller.profile?.userId != profile.userId) return;
    // The sign-out leaves the VPN of another account of this Mac running.
    if ((controller.requiresExplicitDisconnect &&
            !controller.usesAnotherAccountsVpn) ||
        controller.isConnectionBusy) {
      final confirmed = await _showProfileDialog<bool>(
        context: context,
        controller: controller,
        userId: profile.userId,
        builder: (dialogContext) => AlertDialog(
          scrollable: true,
          title: Text(context.tr('Se déconnecter du compte ?')),
          content: Text(
            context.tr(
              'Cette action ferme votre session et demande l’arrêt du VPN.',
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialogContext, false),
              child: Text(context.tr('Annuler')),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(dialogContext, true),
              child: Text(context.tr('Se déconnecter du compte')),
            ),
          ],
        ),
      );
      if (confirmed != true) return;
    }
    if (controller.profile?.userId != profile.userId ||
        controller.isRemovingDevice ||
        controller.isSigningOut) {
      return;
    }
    await controller.signOut();
    if (context.mounted &&
        controller.profile != null &&
        controller.errorMessage != null) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(context.tr(controller.errorMessage!))),
      );
    }
  }
}

/// Signs out and also removes this PC from the account and erases its local
/// VPN identity, after a confirmation that says so.
Future<void> _forgetThisDevice(
  BuildContext context,
  AppController controller,
  String userId,
) async {
  final confirmed = await _showProfileDialog<bool>(
    context: context,
    controller: controller,
    userId: userId,
    builder: (dialogContext) => AlertDialog(
      scrollable: true,
      title: Text(context.tr('Se déconnecter et oublier cet appareil ?')),
      content: Text(
        context.tr(
          'Cette action arrête le VPN, retire ce PC de votre compte, efface son identité VPN locale et ferme votre session. Une nouvelle connexion l’ajoutera comme nouvel appareil.',
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(dialogContext, false),
          child: Text(context.tr('Annuler')),
        ),
        FilledButton(
          key: const ValueKey('account-forget-device-confirm'),
          style: FilledButton.styleFrom(
            backgroundColor: Theme.of(dialogContext).colorScheme.error,
            foregroundColor: Theme.of(dialogContext).colorScheme.onError,
          ),
          onPressed: () => Navigator.pop(dialogContext, true),
          child: Text(context.tr('Se déconnecter et oublier cet appareil')),
        ),
      ],
    ),
  );
  if (confirmed != true || !context.mounted) return;
  if (controller.profile?.userId != userId ||
      controller.isRemovingDevice ||
      controller.isSigningOut) {
    return;
  }
  final result = await controller.signOutAndForgetDevice();
  if (!context.mounted) return;
  final remaining = controller.profile?.userId;
  if (remaining != null && remaining != userId) return;
  if (result == DeviceForgetResult.failed && remaining == null) {
    await _showDeviceRemovalNotice(context, controller, signInRequired: true);
    return;
  }
  final message = switch (result) {
    DeviceForgetResult.forgotten => 'Cet appareil a été retiré de votre compte, son identité VPN locale est effacée et votre session est fermée.',
    DeviceForgetResult.forgottenLocallyOnly => 'L’identité VPN locale est effacée et votre session est fermée. Si ce PC figure encore dans la liste de vos appareils, retirez-le depuis un autre appareil.',
    DeviceForgetResult.forgottenWithLocalCleanupWarning =>
      controller.errorMessage ??
          'L’accès VPN a été retiré, mais le nettoyage local n’a pas pu être terminé.',
    DeviceForgetResult.failed =>
      controller.deviceErrorMessage ??
          controller.errorMessage ??
          (controller.isConnectionBusy
              ? 'Veuillez patienter pendant l’opération VPN en cours.'
              : 'Cet appareil n’a pas pu être retiré.'),
  };
  // The account may have been reopened while the service was answering.
  // A transient notice on the page behind it can disappear unread.
  if (result != DeviceForgetResult.forgotten) {
    await _showDeviceRemovalNotice(context, controller, message: message);
    return;
  }
  ScaffoldMessenger.of(context)
      .showSnackBar(SnackBar(content: Text(context.tr(message))));
}

final _deviceRemovalNotices = Expando<Future<void>>();

/// Both account expiry and sign-out can open a mandatory sign-in at the
/// end of the frame. Keep the outcome above it until acknowledged, and
/// retire it if another account takes over.
Future<void> _showDeviceRemovalNotice(
  BuildContext context,
  AppController controller, {
  String message = 'Cet appareil n’a pas pu être retiré.',
  bool signInRequired = false,
}) async {
  final userId = controller.profile?.userId;
  await WidgetsBinding.instance.endOfFrame;
  if (!context.mounted) return;
  final notice = _showProfileDialog<void>(
    context: context,
    controller: controller,
    userId: userId,
    barrierDismissible: false,
    builder: (dialogContext) => AlertDialog(
      key: const ValueKey('account-forget-notice'),
      scrollable: true,
      title: Text(dialogContext.tr('À vérifier')),
      content: Text(
        [
          dialogContext.tr(message),
          if (signInRequired)
            dialogContext.tr(
              'Connectez-vous à votre compte pour gérer vos appareils.',
            ),
        ].join('\n\n'),
      ),
      actions: [
        TextButton(
          onPressed: () => _showDiagnosticsDialog(dialogContext, controller),
          child: Text(dialogContext.tr('Diagnostic local')),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(dialogContext),
          child: Text(dialogContext.tr('Fermer')),
        ),
      ],
    ),
  );
  _deviceRemovalNotices[controller] = notice;
  try {
    await notice;
  } finally {
    if (identical(_deviceRemovalNotices[controller], notice)) {
      _deviceRemovalNotices[controller] = null;
    }
  }
}

class _AccountDialog extends StatefulWidget {
  const _AccountDialog({
    required this.controller,
    required this.userId,
    required this.email,
  });

  final AppController controller;
  final String userId;
  final String email;

  @override
  State<_AccountDialog> createState() => _AccountDialogState();
}

class _AccountDialogState extends State<_AccountDialog> {
  final accountScrollController = ScrollController();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && widget.controller.profile?.userId == widget.userId) {
        unawaited(widget.controller.refreshSubscription());
      }
    });
  }

  @override
  void dispose() {
    accountScrollController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final dialogContext = context;
    return AnimatedBuilder(
      animation: widget.controller,
      builder: (context, _) => AlertDialog(
        title: Row(
          children: [
            const Icon(Icons.account_circle_outlined, size: 25),
            const SizedBox(width: 12),
            Expanded(child: Text(context.tr('Mon compte'))),
          ],
        ),
        content: SizedBox(
          width: 440,
          child: Scrollbar(
            controller: accountScrollController,
            thumbVisibility: true,
            child: SingleChildScrollView(
              controller: accountScrollController,
              padding: const EdgeInsetsDirectional.only(end: 12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: Theme.of(dialogContext)
                          .colorScheme
                          .surfaceContainerHighest,
                      borderRadius: BorderRadius.circular(6),
                    ),
                    child: SelectableText(
                      widget.email,
                      style: Theme.of(dialogContext).textTheme.bodyLarge
                          ?.copyWith(fontWeight: FontWeight.w600),
                    ),
                  ),
                  const SizedBox(height: 16),
                  _AccountSubscriptionPanel(
                    controller: widget.controller,
                    accountIsCurrent:
                        widget.controller.profile?.userId == widget.userId,
                  ),
                  const SizedBox(height: 10),
                  OutlinedButton.icon(
                    onPressed: () =>
                        _openWebsite(context, BrandConfig.portalDashboard),
                    icon: const Icon(Icons.open_in_new),
                    label: Text(context.tr('Gérer mon abonnement sur le Web')),
                  ),
                  if (widget.controller.vpnStatus == VpnStatus.blocked) ...[
                    const SizedBox(height: 8),
                    Text(
                      context.tr(_webBlockedMessage),
                      style: Theme.of(dialogContext).textTheme.bodySmall,
                    ),
                  ],
                  const SizedBox(height: 12),
                  const Divider(),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    style: FilledButton.styleFrom(
                      backgroundColor: Theme.of(dialogContext)
                          .colorScheme
                          .error,
                      foregroundColor: Theme.of(dialogContext)
                          .colorScheme
                          .onError,
                    ),
                    onPressed:
                        widget.controller.isRemovingDevice ||
                            widget.controller.isSigningOut
                        ? null
                        : () => Navigator.pop(dialogContext, 'signOut'),
                    icon: const Icon(Icons.logout),
                    label: Text(context.tr('Se déconnecter du compte')),
                  ),
                  const SizedBox(height: 4),
                  OutlinedButton.icon(
                    key: const ValueKey('account-forget-device'),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: Theme.of(dialogContext)
                          .colorScheme
                          .error,
                    ),
                    onPressed:
                        widget.controller.runtimeOwnedByAnotherUser ||
                            widget.controller.isRemovingDevice ||
                            widget.controller.isSigningOut
                        ? null
                        : () => Navigator.pop(dialogContext, 'forgetDevice'),
                    icon: const Icon(Icons.phonelink_erase_outlined),
                    label: Text(
                      context.tr('Se déconnecter et oublier cet appareil'),
                    ),
                  ),
                  const SizedBox(height: 4),
                  TextButton.icon(
                    onPressed: () => Navigator.pop(dialogContext, 'quit'),
                    icon: const Icon(Icons.power_settings_new),
                    label: Text(context.tr('Quitter FuzeVPN')),
                  ),
                ],
              ),
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: Text(context.tr('Fermer')),
          ),
        ],
      ),
    );
  }
}

Future<void> _confirmIdentityReset(
  BuildContext context,
  AppController controller, {
  bool replaceCurrentDevice = false,
}) async {
  context = _lastingContext(context);
  final userId = controller.profile?.userId;
  final confirmed = await _showProfileDialog<bool>(
    context: context,
    controller: controller,
    userId: userId,
    builder: (dialogContext) => AlertDialog(
      scrollable: true,
      title: Text(context.tr('Créer une nouvelle identité VPN ?')),
      content: Text(
        context.tr(
          'Le tunnel VPN sera déconnecté et l’identité VPN locale actuelle sera supprimée. Une nouvelle identité sera créée pour ce compte uniquement.',
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(context.tr('Annuler')),
        ),
        FilledButton(
          onPressed: () => Navigator.of(dialogContext).pop(true),
          child: Text(context.tr('Continuer')),
        ),
      ],
    ),
  );
  // The dialog names this account only.
  if (confirmed == true && controller.profile?.userId == userId) {
    await controller.retryAfterIdentityReset(
      replaceCurrentDevice: replaceCurrentDevice,
    );
  }
}

Future<void> _showNodeUnavailableDialog(
  BuildContext context,
  AppController controller,
) async {
  // From a retained kill switch a toggle would only disconnect: offer the
  // retry only when the same connection can run again with WFP in place.
  final canRetry = controller.canRetryConnection;
  context = _lastingContext(context);
  final action = await showDialog<String>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      scrollable: true,
      title: Text(context.tr('Emplacement indisponible')),
      content: Text(
        context.tr('Réessayez maintenant ou choisissez un autre emplacement.'),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(),
          child: Text(context.tr('Annuler')),
        ),
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop('location'),
          child: Text(context.tr('Choisir un emplacement')),
        ),
        if (canRetry)
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop('retry'),
            child: Text(context.tr('Réessayer')),
          ),
      ],
    ),
  );
  if (action == 'location') {
    controller.selectSection(AppSection.locations);
  } else if (action == 'retry') {
    await controller.retryConnection();
  }
}

final _activeSignInRequests = Expando<_SignInRequest>();

Future<void> _showSignInDialog(
  BuildContext context,
  AppController controller, {
  bool resumeConnection = false,
  bool authenticationRequired = false,
  bool fromAccount = false,
}) {
  if (controller.savedSessionVerificationPending) {
    return controller.retrySavedSessionVerification();
  }
  // An explicit visit to My account is also how a signed-out user
  // opens Quit. Keep the dialog's exit and cancel actions available,
  // with credentials and browser sign-in disabled until Disconnect.
  if (controller.signInRequiresDisconnect && !fromAccount) {
    final message = context.tr(
      'Déconnectez le VPN avant de vous connecter à votre compte.',
    );
    controller.selectSection(AppSection.connection);
    ScaffoldMessenger.maybeOf(context)
        ?.showSnackBar(SnackBar(content: Text(message)));
    return Future<void>.value();
  }
  authenticationRequired |=
      controller.isInitialized &&
      controller.profile == null &&
      !controller.runtimeVerificationPending &&
      !controller.requiresExplicitDisconnect &&
      !controller.signInRequiresDisconnect &&
      !controller.runtimeOwnedByAnotherUser &&
      !controller.isConnectionBusy;
  if (_activeSignInRequests[controller] case final request?) {
    request.merge(
      resumeConnection: resumeConnection,
      authenticationRequired: authenticationRequired,
    );
    return request.completion;
  }
  final request = _SignInRequest(
    controller,
    resumeConnection: resumeConnection,
    authenticationRequired: authenticationRequired,
  );
  _activeSignInRequests[controller] = request;
  return request.completion = _presentSignInDialog(
    context,
    controller,
    request,
  );
}

Future<void> _presentSignInDialog(
  BuildContext context,
  AppController controller,
  _SignInRequest request,
) async {
  try {
    final navigator = Navigator.of(context, rootNavigator: true);
    final signedIn = await navigator.push<bool>(
      _SignInRoute(
        context: context,
        controller: controller,
        request: request,
        themes: InheritedTheme.capture(from: context, to: navigator.context),
      ),
    );
    if (identical(_activeSignInRequests[controller], request)) {
      _activeSignInRequests[controller] = null;
    }
    if (signedIn == true && navigator.mounted) {
      ScaffoldMessenger.of(navigator.context).showSnackBar(
        SnackBar(
          content: Text(navigator.context.tr('Vous êtes connecté à FuzeVPN.')),
        ),
      );
      if (controller.canRetryWhileBlocked) {
        // Signed in again under the kill switch: it stays until the tunnel
        // is up. Not after a Disconnect that failed.
        await controller.retryConnection();
      } else if (request.resumeConnection &&
          !controller.requiresExplicitDisconnect) {
        await controller.quickConnect();
      }
    } else if (signedIn != true) {
      controller.dismissSignInRefusal();
      if (request.authenticationRequired &&
          navigator.mounted &&
          _needsRuntimeAction(controller)) {
        controller.selectSection(AppSection.connection);
      }
    }
  } finally {
    if (identical(_activeSignInRequests[controller], request)) {
      _activeSignInRequests[controller] = null;
    }
  }
}

// A tunnel can become visible only after a sign-in attempt. The user must
// be able to leave the prompt to stop it or retry Windows verification.
bool _needsRuntimeAction(AppController controller) =>
    controller.requiresExplicitDisconnect ||
    controller.signInRequiresDisconnect ||
    controller.runtimeVerificationPending ||
    controller.runtimeOwnedByAnotherUser;

class _SignInRequest extends ChangeNotifier {
  _SignInRequest(
    this._controller, {
    required bool resumeConnection,
    required this.authenticationRequired,
  }) {
    if (resumeConnection) _resumeEpoch = _controller.signInResumeEpoch;
  }

  final AppController _controller;

  // When the connection to resume was asked for.
  int? _resumeEpoch;

  /// A connection asked for before the user stopped the VPN is not resumed.
  bool get resumeConnection => _resumeEpoch == _controller.signInResumeEpoch;
  bool authenticationRequired;
  late Future<void> completion;

  void merge({
    required bool resumeConnection,
    required bool authenticationRequired,
  }) {
    if (resumeConnection) _resumeEpoch = _controller.signInResumeEpoch;
    if (authenticationRequired && !this.authenticationRequired) {
      this.authenticationRequired = true;
      notifyListeners();
    }
  }
}

class _SignInRoute extends DialogRoute<bool> {
  _SignInRoute({
    required super.context,
    required AppController controller,
    required this.request,
    required super.themes,
  }) : appController = controller,
       super(
         builder: (_) => ListenableBuilder(
           listenable: request,
           builder: (_, _) => _SignInDialog(
             controller: controller,
             authenticationRequired: request.authenticationRequired,
           ),
         ),
       ) {
    request.addListener(changedInternalState);
    appController.addListener(changedInternalState);
  }

  final _SignInRequest request;
  final AppController appController;

  @override
  bool get barrierDismissible =>
      (!request.authenticationRequired || _needsRuntimeAction(appController)) &&
      !appController.browserSignInBusy;

  @override
  void dispose() {
    request.removeListener(changedInternalState);
    appController.removeListener(changedInternalState);
    request.dispose();
    super.dispose();
  }
}

class _SignInDialog extends StatefulWidget {
  const _SignInDialog({
    required this.controller,
    required this.authenticationRequired,
  });

  final AppController controller;
  final bool authenticationRequired;

  @override
  State<_SignInDialog> createState() => _SignInDialogState();
}

class _SignInDialogState extends State<_SignInDialog> {
  final _emailController = TextEditingController();
  final _passwordController = TextEditingController();
  final _submissionErrorKey = GlobalKey();
  final _languageErrorKey = GlobalKey();
  int _languageAttempt = 0;
  String? _languageErrorMessage;
  bool _isSubmitting = false;
  bool _isBrowserSubmitting = false;
  bool _isReopeningBrowser = false;
  int _browserAttempt = 0;
  String? _submissionErrorMessage;

  bool get _browserActive =>
      _isBrowserSubmitting || widget.controller.browserSignInBusy;
  bool get _browserCommitting =>
      widget.controller.browserSignInStatus ==
      BrowserSignInStatus.completingSignIn;

  @override
  void dispose() {
    _browserAttempt++;
    if (_isBrowserSubmitting) widget.controller.cancelBrowserSignIn();
    _emailController.clear();
    _passwordController.clear();
    _emailController.dispose();
    _passwordController.dispose();
    super.dispose();
  }

  void _completeSignIn() {
    // Tray actions can cover this dialog while authentication is pending.
    // A successful login must never answer a different confirmation.
    final route = ModalRoute.of<bool>(context);
    if (route == null || !route.isActive) return;
    final navigator = Navigator.of(context);
    if (route.isCurrent) {
      navigator.pop(true);
    } else {
      navigator.removeRoute(route, true);
    }
  }

  Future<void> _selectLanguage(AppLanguage language) async {
    final attempt = ++_languageAttempt;
    final error = await widget.controller.setLanguage(language);
    if (!mounted || attempt != _languageAttempt) return;
    setState(() => _languageErrorMessage = error);
    if (error != null) _revealError(_languageErrorKey);
  }

  Future<void> _submit() async {
    if (_isSubmitting ||
        _browserActive ||
        widget.controller.signInRequiresDisconnect) {
      return;
    }
    setState(() {
      _isSubmitting = true;
      _submissionErrorMessage = null;
    });
    final success = await widget.controller.signIn(
      email: _emailController.text.trim(),
      password: _passwordController.text,
    );
    if (!mounted) return;
    if (success) {
      _completeSignIn();
    } else {
      setState(() {
        _isSubmitting = false;
        _submissionErrorMessage = widget.controller.errorMessage;
      });
      _revealError(_submissionErrorKey);
    }
  }

  void _revealError(GlobalKey key) {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      final errorContext = key.currentContext;
      if (errorContext != null) {
        unawaited(Scrollable.ensureVisible(errorContext, alignment: 0.5));
      }
    });
  }

  Future<void> _signInWithBrowser() async {
    if (_isSubmitting ||
        _browserActive ||
        widget.controller.browserSignInBlocked) {
      return;
    }
    final attempt = ++_browserAttempt;
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() {
      _isBrowserSubmitting = true;
      _submissionErrorMessage = null;
    });
    var success = false;
    String? failure;
    try {
      success = await widget.controller.signInWithBrowser();
      failure = widget.controller.browserSignInErrorMessage;
    } catch (_) {
      failure =
          'La connexion par navigateur n’a pas pu être terminée. Réessayez.';
    }
    if (!mounted || attempt != _browserAttempt) return;
    if (success) {
      _isBrowserSubmitting = false;
      _completeSignIn();
    } else {
      setState(() {
        _isBrowserSubmitting = false;
        _submissionErrorMessage = failure;
      });
      _revealError(_submissionErrorKey);
    }
  }

  Future<void> _reopenBrowser() async {
    if (!_browserActive || _browserCommitting || _isReopeningBrowser) return;
    final attempt = _browserAttempt;
    setState(() => _isReopeningBrowser = true);
    try {
      await widget.controller.reopenBrowserSignIn();
    } catch (_) {
      if (mounted && attempt == _browserAttempt) {
        setState(() {
          _submissionErrorMessage = 'Le navigateur n’a pas pu être ouvert.';
        });
      }
    } finally {
      if (mounted && attempt == _browserAttempt) {
        setState(() => _isReopeningBrowser = false);
      }
    }
  }

  void _cancelBrowserSignIn() {
    if (_browserCommitting) return;
    _browserAttempt++;
    widget.controller.cancelBrowserSignIn();
    setState(() {
      _isBrowserSubmitting = false;
      _isReopeningBrowser = false;
      _submissionErrorMessage = null;
    });
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.controller,
    builder: (context, _) => _buildDialog(context),
  );

  Widget _buildDialog(BuildContext context) {
    final busy = _isSubmitting || _browserActive;
    final disconnectFirst = widget.controller.signInRequiresDisconnect;
    final canDismiss =
        !widget.authenticationRequired ||
        _needsRuntimeAction(widget.controller);
    // The relay of the extension carries the requests of this application
    // only, not those of the browser.
    final browserBlocked = widget.controller.browserSignInBlocked;
    final compact = MediaQuery.sizeOf(context).height < 700;
    final sectionGap = compact ? 12.0 : 18.0;
    return PopScope(
      canPop: canDismiss && !busy,
      child: AlertDialog(
        scrollable: true,
        titlePadding: compact ? const EdgeInsets.fromLTRB(24, 20, 24, 0) : null,
        contentPadding: compact
            ? const EdgeInsets.fromLTRB(24, 12, 24, 12)
            : null,
        actionsPadding: compact
            ? const EdgeInsets.fromLTRB(24, 0, 24, 16)
            : null,
        title: Row(
          children: [
            Container(
              padding: const EdgeInsets.all(9),
              decoration: BoxDecoration(
                color: Theme.of(context).colorScheme.primaryContainer,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Icon(
                Icons.login,
                size: 22,
                color: Theme.of(context).colorScheme.onPrimaryContainer,
              ),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Text(
                context.tr('Se connecter'),
                style: Theme.of(context).textTheme.titleLarge,
              ),
            ),
            // The settings stay out of reach until the sign-in.
            PopupMenuButton<AppLanguage>(
              key: const ValueKey('sign-in-language'),
              tooltip: context.tr('Langue'),
              icon: const Icon(Icons.language_outlined),
              constraints: const BoxConstraints(minWidth: 200, maxHeight: 440),
              initialValue: widget.controller.language,
              onSelected: _selectLanguage,
              itemBuilder: (context) => [
                for (final language in AppLanguage.sortedValues)
                  PopupMenuItem(
                    value: language,
                    child: Text(
                      AppLocalizations.of(context).strings
                          .languageName(language),
                      textDirection: language == AppLanguage.system
                          ? null
                          : language.isRightToLeft
                          ? TextDirection.rtl
                          : TextDirection.ltr,
                    ),
                  ),
              ],
            ),
          ],
        ),
        content: SizedBox(
          width: 420,
          child: SingleChildScrollView(
            child: AutofillGroup(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (_languageErrorMessage case final error?) ...[
                    Align(
                      key: _languageErrorKey,
                      alignment: AlignmentDirectional.centerStart,
                      child: Semantics(
                        key: const ValueKey('sign-in-language-error'),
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
                    const SizedBox(height: 12),
                  ],
                  Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: Text(
                      context.tr(
                        'Utilisez votre compte FuzeVPN. La création de compte se fait sur le Web.',
                      ),
                      style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                        color: Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ),
                  // The page that says so is behind this window.
                  for (final (key, notice) in [
                    if (widget.controller.applicationLocationRequired)
                      (
                        'sign-in-application-location',
                        applicationLocationRequiredMessage,
                      ),
                    if (widget.controller.killSwitchReleaseNotice
                        case final notice?)
                      ('sign-in-kill-switch-release', notice),
                  ]) ...[
                    const SizedBox(height: 12),
                    Align(
                      alignment: AlignmentDirectional.centerStart,
                      child: Text(
                        context.tr(notice),
                        key: ValueKey(key),
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.error,
                        ),
                      ),
                    ),
                  ],
                  SizedBox(height: compact ? 12 : 20),
                  if (_browserActive)
                    _browserWaitingCard(context)
                  else ...[
                    SizedBox(
                      width: double.infinity,
                      child: OutlinedButton.icon(
                        key: const ValueKey('sign-in-browser'),
                        onPressed: busy || browserBlocked
                            ? null
                            : _signInWithBrowser,
                        icon: const Icon(Icons.open_in_browser_outlined),
                        label: Text(context.tr('Continuer dans le navigateur')),
                      ),
                    ),
                    if (browserBlocked && !disconnectFirst) ...[
                      const SizedBox(height: 8),
                      Text(
                        context.tr(
                          'Le kill switch bloque le navigateur. Utilisez votre adresse e-mail et votre mot de passe, ou déconnectez d’abord le VPN.',
                        ),
                        key: const ValueKey('sign-in-browser-blocked'),
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                    ],
                    SizedBox(height: sectionGap),
                    Row(
                      children: [
                        const Expanded(child: Divider()),
                        const SizedBox(width: 12),
                        Flexible(
                          flex: 2,
                          fit: FlexFit.tight,
                          child: Text(
                            context.tr('ou par e-mail'),
                            textAlign: TextAlign.center,
                            style: Theme.of(context).textTheme.bodySmall
                                ?.copyWith(
                                  color: Theme.of(context)
                                      .colorScheme
                                      .onSurfaceVariant,
                                ),
                          ),
                        ),
                        const SizedBox(width: 12),
                        const Expanded(child: Divider()),
                      ],
                    ),
                    SizedBox(height: sectionGap),
                    TextField(
                      controller: _emailController,
                      enabled: !busy && !disconnectFirst,
                      textDirection: TextDirection.ltr,
                      keyboardType: TextInputType.emailAddress,
                      autofillHints: const [AutofillHints.email],
                      textInputAction: TextInputAction.next,
                      autofocus: true,
                      decoration: InputDecoration(
                        labelText: context.tr('Adresse e-mail'),
                        prefixIcon: const Icon(Icons.alternate_email),
                      ),
                    ),
                    SizedBox(height: compact ? 12 : 14),
                    TextField(
                      controller: _passwordController,
                      enabled: !busy && !disconnectFirst,
                      obscureText: true,
                      enableSuggestions: false,
                      autocorrect: false,
                      autofillHints: const [AutofillHints.password],
                      onSubmitted: disconnectFirst ? null : (_) => _submit(),
                      decoration: InputDecoration(
                        labelText: context.tr('Mot de passe'),
                        prefixIcon: const Icon(Icons.lock_outline),
                      ),
                    ),
                  ],
                  if (disconnectFirst) ...[
                    const SizedBox(height: 12),
                    Semantics(
                      liveRegion: true,
                      child: Text(
                        context.tr(
                          'Déconnectez le VPN avant de vous connecter à votre compte.',
                        ),
                        key: const ValueKey('sign-in-disconnect-first'),
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.error,
                        ),
                      ),
                    ),
                  ] else if (!_browserActive &&
                      _submissionErrorMessage != null) ...[
                    const SizedBox(height: 12),
                    Align(
                      key: _submissionErrorKey,
                      alignment: AlignmentDirectional.centerStart,
                      child: Semantics(
                        key: const ValueKey('sign-in-submission-error'),
                        liveRegion: true,
                        child: Text(
                          context.tr(_submissionErrorMessage!),
                          style: TextStyle(
                            color: Theme.of(context).colorScheme.error,
                          ),
                        ),
                      ),
                    ),
                  ],
                  SizedBox(height: sectionGap),
                  const Divider(),
                  SizedBox(height: compact ? 2 : 6),
                  Column(
                    children: [
                      TextButton(
                        onPressed: busy
                            ? null
                            : () => _openWebsite(
                                context,
                                BrandConfig.portalRegister,
                              ),
                        child: Text(context.tr('Créer un compte sur le Web')),
                      ),
                      Row(
                        children: [
                          Expanded(
                            child: TextButton(
                              onPressed: busy
                                  ? null
                                  : () => _showUpdatesDialog(
                                      context,
                                      widget.controller,
                                    ),
                              child: Text(
                                context.tr('Mises à jour'),
                                textAlign: TextAlign.center,
                              ),
                            ),
                          ),
                          Expanded(
                            child: TextButton(
                              onPressed: busy
                                  ? null
                                  : () => _showDiagnosticsDialog(
                                      context,
                                      widget.controller,
                                    ),
                              child: Text(
                                context.tr('Diagnostic local'),
                                textAlign: TextAlign.center,
                              ),
                            ),
                          ),
                        ],
                      ),
                      // This dialog covers the settings: without an account,
                      // the extension is removed from here.
                      if (PlatformFeatures.networkExtension) ...[
                        TextButton(
                          key: const ValueKey(
                            'sign-in-uninstall-network-extension',
                          ),
                          onPressed:
                              busy ||
                                  !widget
                                      .controller
                                      .canUninstallNetworkExtension
                              ? null
                              : () => unawaited(
                                  _confirmNetworkExtensionUninstall(
                                    context,
                                    widget.controller,
                                  ),
                                ),
                          child: Text(
                            context.tr('Désinstaller l’extension réseau'),
                            textAlign: TextAlign.center,
                          ),
                        ),
                        if (widget.controller.networkExtensionMessage != null)
                          _NetworkExtensionMessage(
                            controller: widget.controller,
                          ),
                      ],
                    ],
                  ),
                ],
              ),
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: busy
                ? null
                : () => requestAppExit(context, widget.controller),
            child: Text(context.tr('Quitter FuzeVPN')),
          ),
          if (canDismiss && !_browserActive)
            TextButton(
              onPressed: _isSubmitting
                  ? null
                  : () => Navigator.of(context).pop(),
              child: Text(context.tr('Annuler')),
            ),
          if (!_browserActive)
            FilledButton(
              onPressed: _isSubmitting || disconnectFirst ? null : _submit,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (_isSubmitting) ...[
                    const SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                    const SizedBox(width: 10),
                  ],
                  Flexible(
                    child: Text(
                      context.tr(_isSubmitting ? 'Connexion…' : 'Se connecter'),
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }

  Widget _browserWaitingCard(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final status = widget.controller.browserSignInStatus;
    final message =
        widget.controller.browserSignInErrorMessage ?? _submissionErrorMessage;
    final title = status == BrowserSignInStatus.openingBrowser
        ? 'Ouverture du navigateur…'
        : _browserCommitting
        ? 'Finalisation de la connexion…'
        : 'Connexion dans le navigateur';
    return Container(
      key: const ValueKey('sign-in-browser-waiting'),
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: scheme.primaryContainer.withValues(alpha: 0.55),
        border: Border.all(color: scheme.outlineVariant),
        borderRadius: BorderRadius.circular(14),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const SizedBox(
                width: 20,
                height: 20,
                child: CircularProgressIndicator(strokeWidth: 2),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Semantics(
                  liveRegion: true,
                  child: Text(
                    context.tr(title),
                    style: Theme.of(context).textTheme.titleSmall,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            context.tr(
              _browserCommitting
                  ? 'Votre compte est en cours de vérification.'
                  : 'Terminez la connexion dans votre navigateur. FuzeVPN vous connectera automatiquement.',
            ),
            style: Theme.of(context).textTheme.bodyMedium
                ?.copyWith(color: scheme.onSurfaceVariant),
          ),
          if (message != null) ...[
            const SizedBox(height: 12),
            Semantics(
              liveRegion: true,
              child: Text(
                context.tr(message),
                style: TextStyle(color: scheme.error),
              ),
            ),
          ],
          if (!_browserCommitting) ...[
            const SizedBox(height: 16),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                OutlinedButton.icon(
                  key: const ValueKey('sign-in-browser-reopen'),
                  onPressed:
                      status == BrowserSignInStatus.openingBrowser ||
                          widget.controller.browserSignInBlocked ||
                          _isReopeningBrowser
                      ? null
                      : _reopenBrowser,
                  icon: const Icon(Icons.open_in_new, size: 18),
                  label: Text(context.tr('Ouvrir à nouveau le navigateur')),
                ),
                TextButton(
                  key: const ValueKey('sign-in-browser-cancel'),
                  onPressed: _cancelBrowserSignIn,
                  child: Text(context.tr('Annuler la connexion')),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

Future<void> _openWebsite(BuildContext context, Uri url) async {
  var opened = false;
  try {
    opened = await launchUrl(url, mode: LaunchMode.externalApplication);
  } on PlatformException {
    // ShellExecute can report a policy/access error instead of returning false.
  }
  if (!opened && context.mounted) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(context.tr('Le navigateur n’a pas pu être ouvert.')),
      ),
    );
  }
}

/// The application shortcut modifier: Command on macOS, Control on Windows.
SingleActivator _shortcut(LogicalKeyboardKey key) =>
    PlatformFeatures.commandShortcuts
    ? SingleActivator(key, meta: true)
    : SingleActivator(key, control: true);
