// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

class _Store extends SecureStore {
  final favoriteWrite = Completer<void>();

  @override
  Future<void> saveFavoriteLocationIds(Iterable<String> values) =>
      favoriteWrite.future;
}

class _Controller extends AppController {
  _Controller(List<Location> catalogue, {super.store}) {
    isInitialized = true;
    isLoadingLocations = false;
    language = AppLanguage.french;
    section = AppSection.locations;
    profile = const UserProfile(
      userId: 'test',
      email: 'test@example.invalid',
      firstName: 'Test',
      emailVerified: true,
    );
    locations = catalogue;
    selectedLocation = catalogue.first;
  }

  @override
  Future<void> initialize() async {}

  @override
  void refreshLocationsIfStale() {}

  @override
  bool canResumeOffline = false;

  int catalogueReads = 0;
  int serverRows = 0;

  @override
  List<Location> get orderedLocations {
    catalogueReads++;
    return super.orderedLocations;
  }

  // A server row requests its own candidate. Counting here also detects
  // eagerly allocated widgets that never make it into the render tree.
  @override
  Location? preferredLocation(List<Location> group) {
    if (group.length == 1) serverRows++;
    return super.preferredLocation(group);
  }
}

Finder _key(String key) => find.byKey(ValueKey(key));

Future<void> _open(WidgetTester tester, _Controller controller) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1080, 680);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(controller.dispose);
  await tester.pumpWidget(FuzeVpnApp(controller: controller));
  await tester.pumpAndSettle();
}

void main() {
  for (final leaveStar in [false, true]) {
    testWidgets('a sorted favorite respects keyboard focus ($leaveStar)', (
      tester,
    ) async {
      final store = _Store();
      final app = _Controller([
        for (final id in ['a', 'b', 'c'])
          Location(
            id: id,
            city: 'Berlin',
            countryCode: 'DE',
            displayName: 'Central',
          ),
      ], store: store);
      await _open(tester, app);
      final search = _key('location-search');
      await tester.enterText(search, 'Central');
      await tester.pumpAndSettle();
      final star = find.descendant(
        of: _key('location-server-b'),
        matching: find.byType(IconButton),
      );
      bool focused() {
        final icon = find.descendant(of: star, matching: find.byType(Icon));
        return Focus.of(tester.element(icon)).hasPrimaryFocus;
      }

      for (var i = 0; i < 30 && !focused(); i++) {
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        await tester.pumpAndSettle();
      }
      expect(focused(), isTrue);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
      expect(app.favoriteLocationIds, isEmpty);
      if (leaveStar) {
        await tester.tap(search);
        await tester.pumpAndSettle();
      }
      store.favoriteWrite.complete();
      await tester.pumpAndSettle();
      expect(app.favoriteLocationIds, {'b'});
      expect(app.orderedLocations.first.id, 'b');
      expect(
        tester.getSemantics(star).label,
        'Retirer des favoris : Central #2, Berlin, Allemagne',
      );
      if (leaveStar) {
        expect(
          tester.widget<TextField>(search).focusNode!.hasPrimaryFocus,
          isTrue,
        );
      } else {
        expect(focused(), isTrue);
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pumpAndSettle();
        expect(app.favoriteLocationIds, isEmpty);
        expect(focused(), isTrue);
        expect(
          tester.getSemantics(star).label,
          'Ajouter aux favoris : Central #2, Berlin, Allemagne',
        );
      }
      expect(app.selectedLocation!.id, 'a');
    }, variant: TargetPlatformVariant.only(TargetPlatform.macOS));
  }

  for (final size in [1000, 5000]) {
    testWidgets('U08 builds a viewport of $size matching servers', (
      tester,
    ) async {
      final app = _Controller([
        for (var index = 0; index < size; index++)
          Location(
            id: 'fr-$index',
            city: 'Lyon ${index % 10}',
            countryCode: 'FR',
            displayName: 'Serveur ${index.toString().padLeft(4, '0')}',
          ),
      ]);
      await _open(tester, app);
      final search = _key('location-search');
      await tester.showKeyboard(search);
      await tester.pumpAndSettle();
      final reads = app.catalogueReads;
      final rss = ProcessInfo.currentRss;
      for (final query in ['s', 'se', 'ser', 'France']) {
        app.serverRows = 0;
        tester.testTextInput.enterText(query);
        final frame = Stopwatch()..start();
        await tester.pump();
        frame.stop();
        // Debug widget-test measurements are diagnostics, not fixed time
        // budgets or a substitute for profiling the target's raster thread.
        debugPrint(
          'U08 n=$size q=$query rows=${app.serverRows} '
          'pump_us=${frame.elapsedMicroseconds} '
          'rss_delta_bytes=${ProcessInfo.currentRss - rss}',
        );
        expect(app.serverRows, inInclusiveRange(1, 32));
        expect(app.catalogueReads, reads);
        expect(_key('location-server-fr-0'), findsOneWidget);
        expect(_key('location-server-fr-${size - 1}'), findsNothing);
      }

      final scroll = tester.widget<CustomScrollView>(
        find.ancestor(of: search, matching: find.byType(CustomScrollView)),
      );
      expect(scroll.semanticChildCount, size);
      final position = scroll.controller!.position;
      app.serverRows = 0;
      position.jumpTo(position.viewportDimension * 7);
      await tester.pumpAndSettle();
      expect(app.serverRows, inInclusiveRange(1, 96));
      expect(_key('location-server-fr-0'), findsNothing);
      app.serverRows = 0;
      tester.testTextInput.enterText('Serveur');
      await tester.pumpAndSettle();
      expect(position.pixels, 0);
      expect(app.serverRows, inInclusiveRange(1, 32));
      expect(_key('location-server-fr-0'), findsOneWidget);
      tester.testTextInput.enterText('absent');
      await tester.pumpAndSettle();
      expect(position.pixels, 0);
      expect(find.text('Aucun emplacement trouvé'), findsOneWidget);
      expect(
        tester.widget<TextField>(search).focusNode!.hasPrimaryFocus,
        isTrue,
      );
      tester.testTextInput.enterText(
        'Serveur ${(size - 1).toString().padLeft(4, '0')}',
      );
      await tester.pumpAndSettle();
      expect(_key('location-server-fr-${size - 1}'), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  }

  testWidgets(
    'U08 rechecks offline access when a grant expires during search',
    (tester) async {
      final app =
          _Controller(const [
              Location(
                id: 'fr',
                city: 'Paris',
                countryCode: 'FR',
                displayName: 'Paris 1',
              ),
            ])
            ..apiReachable = false
            ..protocolPreference = VpnProtocolPreference.stealth
            ..vpnProtocol = VpnProtocol.stealth
            ..canResumeOffline = true;
      await _open(tester, app);
      final search = _key('location-search');
      await tester.enterText(search, 'par');
      await tester.pumpAndSettle();
      expect(_key('location-server-fr'), findsOneWidget);
      // Time alone can invalidate the offline grant without a notification.
      app.canResumeOffline = false;
      tester.testTextInput.enterText('paris');
      await tester.pumpAndSettle();
      expect(_key('location-server-fr'), findsNothing);
      expect(find.text('Service indisponible'), findsOneWidget);
    },
  );

  testWidgets('U08 updates for language, recents and a durable favorite', (
    tester,
  ) async {
    const berlin = Location(
      id: 'de',
      city: 'Berlin',
      countryCode: 'DE',
      displayName: 'Node Berlin',
    );
    const paris = Location(
      id: 'fr',
      city: 'Paris',
      countryCode: 'FR',
      displayName: 'Node Paris',
    );
    final store = _Store();
    final app = _Controller([berlin, paris], store: store);
    await _open(tester, app);
    double top(String key) => tester.getTopLeft(_key('location-$key')).dy;
    expect(top('open-country-DE'), lessThan(top('open-country-FR')));
    app
      ..language = AppLanguage.english
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(top('open-country-FR'), lessThan(top('open-country-DE')));

    await tester.enterText(_key('location-search'), 'node');
    await tester.pumpAndSettle();
    expect(top('server-de'), lessThan(top('server-fr')));
    app.recentLocationIds.add('fr');
    app.notifyListeners();
    await tester.pumpAndSettle();
    expect(top('server-fr'), lessThan(top('server-de')));

    final saving = app.toggleFavoriteLocation(berlin);
    await tester.pumpAndSettle();
    expect(top('server-fr'), lessThan(top('server-de')));
    store.favoriteWrite.complete();
    await saving;
    await tester.pumpAndSettle();
    expect(top('server-de'), lessThan(top('server-fr')));
    app.favoriteLocationIds.clear();
    app.notifyListeners();
    await tester.pumpAndSettle();
    expect(top('server-fr'), lessThan(top('server-de')));

    app.orderedLocations.clear();
    expect(app.orderedLocations, [paris, berlin]);
    app.locations[1] = const Location(
      id: 'fr',
      city: 'Marseille',
      countryCode: 'FR',
      displayName: 'Marseille 1',
    );
    app.notifyListeners();
    await tester.pumpAndSettle();
    expect(_key('location-server-fr'), findsNothing);
    await tester.enterText(_key('location-search'), 'marseille');
    await tester.pumpAndSettle();
    expect(_key('location-server-fr'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
