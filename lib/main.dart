// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:ui';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart' show SemanticsBinding;

import 'app_controller.dart';
import 'app_exit.dart';
import 'app_shell.dart';
import 'app_theme.dart';
import 'brand_config.dart';
import 'core/diagnostic_log.dart';
import 'core/models.dart' show VpnStatus;
import 'core/platform_features.dart';
import 'core/tray_controller.dart';
import 'core/window_bridge.dart';
import 'l10n/app_localizations.dart';
import 'l10n/framework_localizations.dart';

/// macOS: Flutter does not read "Reduce motion" there, and its own animations
/// (side menu, dialogs, menus) ask the binding, not [MediaQuery].
mixin ReducedMotionBinding on SemanticsBinding {
  @override
  bool get disableAnimations =>
      super.disableAnimations || WindowBridge.presentation.value.reduceMotion;
}

class _FuzeVpnBinding extends WidgetsFlutterBinding with ReducedMotionBinding {}

Future<void> main() async {
  _FuzeVpnBinding();
  installGlobalErrorHandlers();
  final controller = AppController();
  final navigatorKey = GlobalKey<NavigatorState>();
  Future<void> confirmExit() async {
    final context = navigatorKey.currentContext;
    if (context != null) await requestAppExit(context, controller);
  }

  // Without a notification-area icon (menu bar extra on macOS), closing the
  // window cannot hide it: the system keeps it open and this opens the same
  // Quit confirmation, so that a way to quit always exists.
  const WindowBridge().setCloseRequestHandler(confirmExit);
  // macOS ends the interface at logout without waiting and leaves the VPN
  // to the network extension: there is nothing to clean up.
  if (PlatformFeatures.sessionEndCleanup) {
    const WindowBridge().setSessionEndingHandler(
      () => cleanUpForSessionEnd(controller),
    );
  }
  await controller.loadMenuBarIcon();
  await TrayController(controller, onQuitRequested: confirmExit).initialize();
  runApp(FuzeVpnApp(controller: controller, navigatorKey: navigatorKey));
}

/// Records every uncaught error in the local diagnostic log, by category
/// only (never its message or stack, which may carry account data), and
/// keeps the interface running. In debug builds Flutter's own reporting
/// still runs as well.
void installGlobalErrorHandlers() {
  final presentError = FlutterError.onError;
  FlutterError.onError = (details) {
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'app',
        event: 'uncaught_error',
        error: details.exception,
        stage: 'flutter_framework',
      ),
    );
    if (kDebugMode) presentError?.call(details);
  };
  // Errors outside the framework's callbacks (asynchronous gaps, timers,
  // platform messages): the root zone's equivalent of runZonedGuarded.
  PlatformDispatcher.instance.onError = (error, stack) {
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'app',
        event: 'uncaught_error',
        error: error,
        stage: 'platform_dispatcher',
      ),
    );
    // Handled: the process keeps running instead of reporting a crash.
    return true;
  };
}

/// Windows ends the session (sign-out, restart, shutdown). An installed copy
/// leaves the VPN to its Windows service, as Quit does. A portable copy's
/// engine stops with this process and would leave its kill switch blocking
/// the network: it runs the explicit stop first, as its Quit does, while
/// Windows waits (the native side bounds the wait).
Future<void> cleanUpForSessionEnd(
  AppController controller, {
  WindowBridge window = const WindowBridge(),
  Duration deadline = const Duration(seconds: 18),
}) async {
  final portable =
      PlatformFeatures.portableDistribution &&
      !controller.updates.canUseInstaller;
  bool engaged() =>
      controller.isStoppingVpn ||
      controller.vpnStatus == VpnStatus.disconnecting ||
      controller.canCancelConnection ||
      controller.requiresExplicitDisconnect ||
      controller.retainsBlockingProtection ||
      controller.runtimeVerificationPending;
  if (!portable || !engaged()) return;
  await window.beginSessionEndCleanup(
    AppStrings.forLanguage(controller.language.resolved).text(
      'FuzeVPN arrête le VPN et retire ses protections avant la fin de la session.',
    ),
  );
  unawaited(() async {
    // A revocation owns the VPN before the server replies. If it is refused,
    // the explicit stop is still owed. Sign-out and installation likewise
    // take over the stop and make an immediate disconnectVpn() a no-op.
    final ready = Completer<void>();
    void checkOwner() {
      if (ready.isCompleted) return;
      if (!engaged() ||
          (!controller.isRevokingCurrentDevice &&
              !controller.isSigningOut &&
              !controller.isInstallingUpdate)) {
        ready.complete();
      }
    }

    controller.addListener(checkOwner);
    try {
      checkOwner();
      // Share one deadline across the wait for the owner and the actual
      // disconnect. A disconnect already in flight returns its own future.
      await ready.future
          .then((_) async {
            if (engaged()) await controller.disconnectVpn();
          })
          .timeout(deadline);
    } catch (_) {
      // The native deadline ends the wait; the outcome is in the log.
    } finally {
      controller.removeListener(checkOwner);
      await window.endSessionEndCleanup();
    }
  }());
}

class FuzeVpnApp extends StatefulWidget {
  const FuzeVpnApp({super.key, this.controller, this.navigatorKey});

  final AppController? controller;
  final GlobalKey<NavigatorState>? navigatorKey;

  @override
  State<FuzeVpnApp> createState() => _FuzeVpnAppState();
}

class _FuzeVpnAppState extends State<FuzeVpnApp> with WidgetsBindingObserver {
  late final AppController _controller = widget.controller ?? AppController();
  (AppLanguage, ThemeMode)? _renderedAppearance;

  // Keep the navigator, themes and localizations out of VPN status updates.
  void _onAppearanceChanged() {
    final next = (_controller.language, _controller.themeMode);
    if (_renderedAppearance != null && next != _renderedAppearance) {
      setState(() {});
    }
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _controller.addListener(_onAppearanceChanged);
    unawaited(const WindowBridge().followPresentation());
    unawaited(_controller.initialize());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _controller.removeListener(_onAppearanceChanged);
    const WindowBridge().stopFollowingPresentation();
    if (widget.controller == null) {
      _controller.dispose();
    }
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) return;
    _controller.renewSessionIfDue();
    _controller.refreshLocationsIfStale();
    unawaited(_controller.refreshLaunchWithWindows());
    unawaited(_controller.refreshNotificationPermission());
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    if (_controller.language == AppLanguage.system) setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final language = _controller.language;
    final themeMode = _controller.themeMode;
    _renderedAppearance = (language, themeMode);
    final locale = language.resolved.locale;
    return MaterialApp(
      navigatorKey: widget.navigatorKey,
      title: BrandConfig.appName,
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(locale: locale),
      darkTheme: AppTheme.dark(locale: locale),
      themeMode: themeMode,
      locale: language.locale,
      supportedLocales: AppStrings.supportedLocales,
      localizationsDelegates: [
        AppLocalizations.delegate,
        ...appFrameworkLocalizationsDelegates,
      ],
      localeListResolutionCallback: (locales, supportedLocales) =>
          AppLanguageLocale.fromLocales(locales).locale,
      builder: (context, child) =>
          _ApplicationMenu(child: _DisplayOptions(child: child!)),
      home: ListenableBuilder(
        listenable: _controller,
        builder: (context, _) => AppShell(controller: _controller),
      ),
    );
  }
}

/// macOS: gives the menu bar of the application the language of the interface,
/// which the user can choose apart from the one of the system.
class _ApplicationMenu extends StatefulWidget {
  const _ApplicationMenu({required this.child});

  final Widget child;

  @override
  State<_ApplicationMenu> createState() => _ApplicationMenuState();
}

class _ApplicationMenuState extends State<_ApplicationMenu> {
  Map<String, String>? _titles;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (!PlatformFeatures.applicationMenu) return;
    final material = MaterialLocalizations.of(context);
    final titles = {
      'about': context.tr('À propos de FuzeVPN'),
      'settings': '${context.tr('Réglages')}…',
      'services': context.tr('Services'),
      'hide': context.tr('Masquer FuzeVPN'),
      'hideOthers': context.tr('Masquer les autres'),
      'showAll': context.tr('Tout afficher'),
      'quit': context.tr('Quitter FuzeVPN'),
      'edit': context.tr('Édition'),
      'undo': context.tr('Annuler la saisie'),
      'redo': context.tr('Rétablir la saisie'),
      'cut': material.cutButtonLabel,
      'copy': material.copyButtonLabel,
      'paste': material.pasteButtonLabel,
      'delete': context.tr('Supprimer'),
      'selectAll': material.selectAllButtonLabel,
      'view': context.tr('Présentation'),
      'window': context.tr('Fenêtre'),
      'close': context.tr('Fermer'),
      'minimize': context.tr('Placer dans le Dock'),
      'zoom': context.tr('Réduire/agrandir'),
      'bringAllToFront': context.tr('Tout ramener au premier plan'),
      'help': context.tr('Aide'),
    };
    if (mapEquals(titles, _titles)) return;
    _titles = titles;
    unawaited(const WindowBridge().setMenuTitles(titles));
  }

  @override
  Widget build(BuildContext context) => widget.child;
}

/// Applies the display options of the system to every page and dialog: those
/// Flutter reads by itself, and on macOS those the runner reports.
class _DisplayOptions extends StatelessWidget {
  const _DisplayOptions({required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) => ValueListenableBuilder(
    valueListenable: WindowBridge.presentation,
    child: child,
    builder: (context, window, child) {
      final media = MediaQuery.of(context);
      final highContrast = media.highContrast || window.increaseContrast;
      final theme = Theme.of(context);
      return MediaQuery(
        data: media.copyWith(
          highContrast: highContrast,
          disableAnimations: media.disableAnimations || window.reduceMotion,
        ),
        child: Theme(
          data: highContrast ? AppTheme.highContrast(theme) : theme,
          child: child!,
        ),
      );
    },
  );
}
