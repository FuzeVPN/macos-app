// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:ui';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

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

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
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
  final language = controller.language == AppLanguage.system
      ? AppLanguageLocale.fromLocale(PlatformDispatcher.instance.locale)
      : controller.language;
  await window.beginSessionEndCleanup(
    AppStrings.forLanguage(language).text(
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

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    unawaited(_controller.initialize());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    if (widget.controller == null) {
      _controller.dispose();
    }
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) _controller.renewSessionIfDue();
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    if (_controller.language == AppLanguage.system) setState(() {});
  }

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
    animation: _controller,
    builder: (context, _) => MaterialApp(
      navigatorKey: widget.navigatorKey,
      title: BrandConfig.appName,
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(
        locale: AppStrings.resolveLocale(
          _controller.language.locale ??
              WidgetsBinding.instance.platformDispatcher.locale,
        ),
      ),
      darkTheme: AppTheme.dark(
        locale: AppStrings.resolveLocale(
          _controller.language.locale ??
              WidgetsBinding.instance.platformDispatcher.locale,
        ),
      ),
      themeMode: _controller.themeMode,
      locale: _controller.language.locale,
      supportedLocales: AppStrings.supportedLocales,
      localizationsDelegates: [
        AppLocalizations.delegate,
        ...appFrameworkLocalizationsDelegates,
      ],
      localeResolutionCallback: (locale, supportedLocales) =>
          AppStrings.resolveLocale(locale),
      home: AppShell(controller: _controller),
    ),
  );
}
