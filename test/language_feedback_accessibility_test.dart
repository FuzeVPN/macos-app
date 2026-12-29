// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:ui' show Tristate;

import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/l10n/date_time_format.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixture;
import 'support/desktop_platforms.dart';

const _error = 'La langue n’a pas pu être enregistrée sur cet ordinateur.';
const _targets = ['192.0.2.0/24', '2001:db8::1', 'example.net', 'example.com'];

class _Store extends fixture.ProbeStore {
  final attempts = <String>[];
  String? saved;
  bool reject = false;
  bool rejectTheme = false;
  final themes = <String>[];
  Completer<void>? gate;
  final plans = <SplitTunnelSettings>[];

  @override
  Future<void> saveAppLanguage(String value) async {
    attempts.add(value);
    final fail = reject;
    await gate?.future;
    if (fail) throw PlatformException(code: 'secure_store_error');
    saved = value;
  }

  @override
  Future<void> saveThemeMode(String value) async {
    await Future<void>.delayed(const Duration(milliseconds: 4));
    themes.add(value);
    if (rejectTheme) throw PlatformException(code: 'secure_store_error');
  }

  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings value) async {
    plans.add(value);
  }

  @override
  Future<void> saveFavoriteLocationIds(Iterable<String> values) async {}
}

class _App extends AppController {
  _App(_Store store, AppLanguage initial, {SplitTunnelMode? mode})
    : super(
        store: store,
        api: fixture.ProbeApi(),
        window: fixture.ProbeWindow(),
        wireguard: fixture.ProbeWireGuard(),
        openVpn: fixture.ProbeOpenVpn(),
      ) {
    isInitialized = true;
    isLoadingLocations = false;
    language = initial;
    if (mode != null) {
      profile = fixture.account;
      section = AppSection.settings;
      splitTunnel = SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        mode: mode,
      );
      for (final entry in _targets) {
        splitTunnel = splitTunnel.withAddedEntry(entry, error: fail)!;
      }
    }
  }

  @override
  Future<void> initialize() async {}
}

Future<void> _open(
  WidgetTester tester,
  _App app,
  Size size, {
  bool privacy = true,
}) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = size;
  addTearDown(tester.view.reset);
  addTearDown(app.dispose);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pumpAndSettle();
  if (privacy && app.section == AppSection.settings) {
    await tester.tap(find.byKey(const ValueKey('settings-category-privacy')));
    await tester.pumpAndSettle();
  }
}

Future<void> _chooseInSettings(
  WidgetTester tester,
  AppLanguage language,
) async {
  final selector = find.byType(DropdownButton<AppLanguage>);
  if (selector.hitTestable().evaluate().isEmpty) {
    await tester.ensureVisible(selector);
    await tester.pumpAndSettle();
  }
  await tester.tap(selector);
  await tester.pumpAndSettle();
  final menu = find.byType(Scrollable).last;
  tester.state<ScrollableState>(menu).position.jumpTo(0);
  await tester.pumpAndSettle();
  final option = find.descendant(
    of: menu,
    matching: find.text(language.nativeName),
  );
  await tester.scrollUntilVisible(option, 160, scrollable: menu);
  await tester.pumpAndSettle();
  await tester.tap(option);
  await tester.pumpAndSettle();
}

Future<void> _choose(WidgetTester tester, AppLanguage language) async {
  final selector = find.byKey(const ValueKey('sign-in-language'));
  await tester.ensureVisible(selector);
  await tester.tap(selector);
  await tester.pumpAndSettle();
  final option = find.text(language.nativeName);
  await tester.ensureVisible(option);
  await tester.pumpAndSettle();
  await tester.tap(option);
  await tester.pumpAndSettle();
}

Finder _removeButton(String target) => find.descendant(
  of: find.widgetWithText(ListTile, target),
  matching: find.byType(IconButton),
);

String _label(AppStrings strings, String target) => strings
    .text('{label} : {value}')
    .replaceAll('{label}', strings.text('Retirer'))
    .replaceAll('{value}', target);

void main() {
  setUpAll(initializeAppDateFormatting);
  setUp(() => withHostPlatform(HostPlatform.macos));
  final mac = TargetPlatformVariant.only(TargetPlatform.macOS);
  final errorRegion = find.byKey(const ValueKey('sign-in-language-error'));
  final settingsError = find.byKey(const ValueKey('settings-language-error'));

  for (final (language, size, scale) in const [
    (AppLanguage.french, Size(1080, 680), 1.0),
    (AppLanguage.hausa, Size(680, 620), 1.5),
    (AppLanguage.arabic, Size(640, 360), 2.0),
  ]) {
    testWidgets('settings reveal the language error once in $language', (
      tester,
    ) async {
      tester.platformDispatcher.textScaleFactorTestValue = scale;
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      final store = _Store()..reject = true;
      final app = _App(store, language)
        ..profile = fixture.account
        ..section = AppSection.settings;
      await _open(tester, app, size, privacy: false);
      await _chooseInSettings(tester, AppLanguage.spanish);
      final message = AppStrings.forLanguage(language).text(_error);
      expect(app.language, language);
      expect(find.text(message), findsOneWidget);
      expect(settingsError.hitTestable(), findsOneWidget);
      final data = tester.getSemantics(settingsError).getSemanticsData();
      expect(data.label, message);
      expect(data.flagsCollection.isLiveRegion, isTrue);
      final selector = find.byType(DropdownButton<AppLanguage>);
      expect(
        tester.widget<DropdownButton<AppLanguage>>(selector).value,
        language,
      );
      store.reject = false;
      await _chooseInSettings(tester, AppLanguage.spanish);
      expect(store.attempts, ['es', 'es']);
      expect(app.language, AppLanguage.spanish);
      expect(settingsError, findsNothing);
      expect(app.settingsPageError, isNull);
    }, variant: mac);
  }

  for (final rejectTheme in [false, true]) {
    testWidgets('queued theme save keeps language feedback ($rejectTheme)', (
      tester,
    ) async {
      final first = Completer<void>();
      final store = _Store()
        ..reject = true
        ..rejectTheme = rejectTheme
        ..gate = first;
      final app = _App(store, AppLanguage.french)
        ..profile = fixture.account
        ..section = AppSection.settings;
      await _open(tester, app, const Size(1080, 680), privacy: false);
      await _chooseInSettings(tester, AppLanguage.spanish);
      await tester.tap(find.text('Sombre'));
      await tester.pumpAndSettle();
      expect(store.themes, isEmpty);
      first.complete();
      await tester.idle();
      await tester.pump(const Duration(milliseconds: 16));
      expect(store.themes, ['dark']);
      expect(find.text(_error), findsOneWidget);
      await tester.pumpAndSettle();
      expect(app.themeMode, rejectTheme ? ThemeMode.light : ThemeMode.dark);
      expect(app.language, AppLanguage.french);
      expect(settingsError.hitTestable(), findsOneWidget);
      final data = tester.getSemantics(settingsError).getSemanticsData();
      expect(data.label, _error);
      expect(data.flagsCollection.isLiveRegion, isTrue);
      final themeError = app.settingsPageError;
      if (rejectTheme) expect(themeError, contains('thème'));

      store.reject = false;
      await _chooseInSettings(tester, AppLanguage.arabic);
      expect(store.attempts, ['es', 'ar']);
      expect(app.language, AppLanguage.arabic);
      expect(settingsError, findsNothing);
      if (rejectTheme) {
        expect(app.settingsPageError, themeError);
        final strings = AppStrings.forLanguage(AppLanguage.arabic);
        expect(find.text(strings.text(themeError!)), findsOneWidget);
      }
    }, variant: mac);
  }

  testWidgets('a newer settings language supersedes a delayed failure', (
    tester,
  ) async {
    final first = Completer<void>();
    final next = Completer<void>();
    final store = _Store()
      ..reject = true
      ..gate = first;
    final app = _App(store, AppLanguage.french)
      ..profile = fixture.account
      ..section = AppSection.settings;
    await _open(tester, app, const Size(1080, 680), privacy: false);
    await _chooseInSettings(tester, AppLanguage.spanish);
    store
      ..reject = false
      ..gate = next;
    await _chooseInSettings(tester, AppLanguage.english);
    first.complete();
    await tester.pumpAndSettle();
    expect(store.attempts, ['es', 'en']);
    expect(find.text(_error), findsNothing);
    expect(app.language, AppLanguage.french);
    next.complete();
    await tester.pumpAndSettle();
    expect(app.language, AppLanguage.english);
    expect(store.saved, 'en');
    expect(settingsError, findsNothing);
  }, variant: mac);

  for (final (language, size, scale) in const [
    (AppLanguage.french, Size(720, 840), 1.0),
    (AppLanguage.hausa, Size(420, 600), 2.0),
    (AppLanguage.arabic, Size(520, 600), 1.5),
  ]) {
    testWidgets(
      'mandatory sign-in announces a failed save and allows retry in $language',
      (tester) async {
        tester.platformDispatcher.textScaleFactorTestValue = scale;
        addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
        final store = _Store()..reject = true;
        final app = _App(store, language);
        await _open(tester, app, size);
        final strings = AppStrings.forLanguage(language);
        expect(find.byType(AlertDialog), findsOneWidget);
        expect(find.text(strings.text('Annuler')), findsNothing);
        await tester.enterText(
          find.byType(TextField).first,
          'test@example.invalid',
        );
        await _choose(tester, AppLanguage.spanish);
        expect(store.attempts, ['es']);
        expect(store.saved, isNull);
        expect(app.language, language);
        expect(app.settingsPageError, _error);
        expect(errorRegion.hitTestable(), findsOneWidget);
        final data = tester.getSemantics(errorRegion).getSemanticsData();
        expect(data.label, strings.text(_error));
        expect(data.flagsCollection.isLiveRegion, isTrue);
        expect(data.flagsCollection.isHidden, isFalse);
        store.reject = false;
        await _choose(tester, AppLanguage.spanish);
        expect(store.attempts, ['es', 'es']);
        expect(store.saved, 'es');
        expect(app.language, AppLanguage.spanish);
        expect(app.settingsPageError, isNull);
        expect(errorRegion, findsNothing);
        expect(find.text('test@example.invalid'), findsOneWidget);
        expect(
          find.text(
            AppStrings.forLanguage(app.language).text('Adresse e-mail'),
          ),
          findsOneWidget,
        );
      },
      variant: mac,
    );
  }

  testWidgets('a superseded failure stays out of the next language selection', (
    tester,
  ) async {
    final first = Completer<void>();
    final next = Completer<void>();
    final store = _Store()
      ..reject = true
      ..gate = first;
    final app = _App(store, AppLanguage.french);
    await _open(tester, app, const Size(720, 840));
    await _choose(tester, AppLanguage.spanish);
    store
      ..reject = false
      ..gate = next;
    await _choose(tester, AppLanguage.english);
    expect(store.attempts, ['es']);
    first.complete();
    await tester.pumpAndSettle();
    expect(store.attempts, ['es', 'en']);
    expect(errorRegion, findsNothing);
    expect(app.language, AppLanguage.french);
    next.complete();
    await tester.pumpAndSettle();
    expect(app.language, AppLanguage.english);
    expect(store.saved, 'en');
    expect(errorRegion, findsNothing);
    expect(app.settingsPageError, isNull);
  }, variant: mac);

  testWidgets('disposing the sign-in dialog during a failed write is safe', (
    tester,
  ) async {
    final pending = Completer<void>();
    final store = _Store()
      ..reject = true
      ..gate = pending;
    final app = _App(store, AppLanguage.french);
    await _open(tester, app, const Size(720, 840));
    await _choose(tester, AppLanguage.spanish);
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();
    pending.complete();
    await tester.pumpAndSettle();
    expect(app.settingsPageError, _error);
    expect(tester.takeException(), isNull);
  }, variant: mac);

  testWidgets('all 70 languages name each split tunnel removal button', (
    tester,
  ) async {
    final app = _App(
      _Store(),
      AppLanguage.french,
      mode: SplitTunnelMode.exclude,
    );
    await _open(tester, app, const Size(1280, 2100));
    final languages = AppLanguage.values.where((entry) => entry.locale != null);
    expect(languages, hasLength(70));
    for (final language in languages) {
      await app.setLanguage(language);
      await tester.pumpAndSettle();
      final strings = AppStrings.forLanguage(language);
      expect(
        find.byTooltip(strings.text('Retirer')),
        findsNWidgets(_targets.length),
      );
      for (final target in _targets) {
        final button = _removeButton(target);
        final data = tester.getSemantics(button).getSemanticsData();
        expect(data.label, _label(strings, target), reason: language.name);
        expect(data.flagsCollection.isButton, isTrue);
        expect(data.hasAction(SemanticsAction.tap), isTrue);
        expect(data.tooltip, isEmpty);
      }
    }
  }, variant: mac);

  testWidgets('the focused favorite button names its location in both states', (
    tester,
  ) async {
    final app = _App(_Store(), AppLanguage.french)
      ..profile = fixture.account
      ..section = AppSection.locations
      ..locations = const [fixture.source, fixture.target]
      ..selectedLocation = fixture.source;
    await _open(tester, app, const Size(1280, 900));
    await tester.enterText(
      find.byKey(const ValueKey('location-search')),
      'Target',
    );
    await tester.pumpAndSettle();
    for (final (star, action, saved) in const [
      (Icons.star_border, 'Ajouter aux favoris', true),
      (Icons.star, 'Retirer des favoris', false),
    ]) {
      final button = find.widgetWithIcon(IconButton, star);
      await tester.ensureVisible(button);
      await tester.pumpAndSettle();
      final icon = find.descendant(of: button, matching: find.byType(Icon));
      Focus.of(tester.element(icon)).requestFocus();
      await tester.pumpAndSettle();
      final data = tester.getSemantics(button).getSemanticsData();
      expect(data.flagsCollection.isFocused, Tristate.isTrue);
      expect(data.label, '$action : Target');
      expect(data.hasAction(SemanticsAction.tap), isTrue);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
      expect(app.isFavoriteLocation(fixture.target), saved);
      expect(app.selectedLocation, fixture.source);
      expect(app.section, AppSection.locations);
    }
  }, variant: mac);

  for (final (mode, language) in const [
    (SplitTunnelMode.exclude, AppLanguage.french),
    (SplitTunnelMode.exclude, AppLanguage.hausa),
    (SplitTunnelMode.include, AppLanguage.arabic),
  ]) {
    testWidgets('Enter removes only the named rule in $mode and $language', (
      tester,
    ) async {
      final store = _Store();
      final app = _App(store, language, mode: mode);
      await _open(tester, app, const Size(1280, 900));
      final strings = AppStrings.forLanguage(language);
      final remaining = [..._targets];
      for (final target in _targets.reversed) {
        final button = _removeButton(target);
        await tester.ensureVisible(button);
        await tester.pumpAndSettle();
        final icon = find.descendant(of: button, matching: find.byType(Icon));
        Focus.of(tester.element(icon)).requestFocus();
        await tester.pumpAndSettle();
        final data = tester.getSemantics(button).getSemanticsData();
        expect(data.flagsCollection.isFocused, Tristate.isTrue);
        expect(data.label, _label(strings, target));
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pumpAndSettle();
        remaining.remove(target);
        expect(button, findsNothing);
        expect(store.plans, hasLength(_targets.length - remaining.length));
        expect(store.plans.last, same(app.splitTunnel));
        expect([
          for (final range in app.splitTunnel.ranges) range.toString(),
          for (final domain in app.splitTunnel.domains) domain.displayName,
        ], remaining);
      }
    }, variant: mac);
  }
}
