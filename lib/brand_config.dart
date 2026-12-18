// SPDX-License-Identifier: MPL-2.0
abstract final class BrandConfig {
  static const appName = 'FuzeVPN';

  /// The application version, set by the macOS build
  /// (`--dart-define=FUZEVPN_VERSION=<CFBundleShortVersionString>`). Windows
  /// reads its version natively and never uses this value.
  static const appVersion = String.fromEnvironment(
    'FUZEVPN_VERSION',
    defaultValue: '1.4.7',
  );
  static const apiBaseUrl = 'https://api.fuzevpn.com';

  static const _publicHost = 'fuzevpn.com';
  static const _portalHost = 'app.fuzevpn.com';
  static const supportedWebsiteLocales = {'fr', 'en', 'es', 'de', 'nl'};

  static String websiteLocale(String? languageCode) {
    final normalized = languageCode?.toLowerCase();
    return supportedWebsiteLocales.contains(normalized) ? normalized! : 'fr';
  }

  static Uri website(String? languageCode) =>
      Uri.https(_publicHost, '/${websiteLocale(languageCode)}/');

  static Uri support(String? languageCode) =>
      Uri.https(_publicHost, '/${websiteLocale(languageCode)}/support');

  /// Where macOS releases are published: there is no in-app updater on
  /// macOS (PlatformFeatures.inAppUpdates).
  static final macOSReleases = Uri.parse(
    const String.fromEnvironment(
      'FUZEVPN_RELEASES_URL',
      defaultValue: 'https://github.com/FuzeVPN/macos-app/releases',
    ),
  );

  static final portalLogin = Uri.https(_portalHost, '/login');

  /// The public desktop client of the browser sign-in. The API registers
  /// `fuzevpn-windows` only; macOS uses it, as Linux does, until a
  /// `fuzevpn-macos` client exists server-side, then switches with
  /// --dart-define=FUZEVPN_BROWSER_CLIENT_ID=fuzevpn-macos. PKCE, not the
  /// client identifier, proves possession.
  static const desktopBrowserClientId = String.fromEnvironment(
    'FUZEVPN_BROWSER_CLIENT_ID',
    defaultValue: 'fuzevpn-windows',
  );
  static final portalDesktopConnect = Uri.https(
    _portalHost,
    '/desktop/connect',
  );
  static final portalRegister = Uri.https(_portalHost, '/register');
  static final portalDashboard = Uri.https(_portalHost, '/dashboard');
  static final portalVerifyEmail = Uri.https(_portalHost, '/verify-email');
}
