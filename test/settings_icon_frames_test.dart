// SPDX-License-Identifier: MPL-2.0
import 'dart:ui' as ui;

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/material_fonts.dart';

class _SettingsController extends AppController {
  _SettingsController(ThemeMode mode)
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
      ) {
    profile = fixtures.account;
    language = AppLanguage.french;
    section = AppSection.settings;
    isInitialized = true;
    themeMode = mode;
  }
  @override
  Future<void> initialize() async {}
  void rebuildFromObservation() => notifyListeners();
}

Finder _category(String name) =>
    find.byKey(ValueKey('settings-category-$name'));

// Sample the final painted frame, including the chip's parent-drawn selection
// overlay. Looking only at Icon/RichText properties would miss that overlay.
Future<_Glyph> _paintedGlyph(
  WidgetTester tester,
  GlobalKey boundaryKey,
  String category,
  IconData iconData,
) async {
  final icon = find.descendant(
    of: _category(category),
    matching: find.byIcon(iconData),
  );
  expect(icon, findsOneWidget);
  final iconWidget = tester.widget<Icon>(icon);
  final foreground =
      iconWidget.color ?? IconTheme.of(tester.element(icon)).color!;
  final render =
      boundaryKey.currentContext!.findRenderObject()! as RenderRepaintBoundary;
  final iconRect = tester
      .getRect(icon)
      .shift(-render.localToGlobal(Offset.zero));
  final captured = await tester.runAsync(() async {
    final image = await render.toImage(pixelRatio: 1);
    final pixels = await image.toByteData(format: ui.ImageByteFormat.rawRgba);
    final width = image.width;
    image.dispose();
    return (pixels: pixels!, width: width);
  });
  final ByteData pixels = captured!.pixels;
  final foregroundArgb = foreground.toARGB32();
  final red = (foregroundArgb >> 16) & 255;
  final green = (foregroundArgb >> 8) & 255;
  final blue = foregroundArgb & 255;
  final mask = <int>{};
  for (var y = 0; y < iconRect.height.ceil(); y++) {
    for (var x = 0; x < iconRect.width.ceil(); x++) {
      final offset =
          ((iconRect.top.floor() + y) * captured.width +
              iconRect.left.floor() +
              x) *
          4;
      // Opaque glyph interiors remain recognizable independently of the chip's
      // animated surface color and the theme's legitimate foreground color.
      if ((pixels.getUint8(offset) - red).abs() <= 8 &&
          (pixels.getUint8(offset + 1) - green).abs() <= 8 &&
          (pixels.getUint8(offset + 2) - blue).abs() <= 8 &&
          pixels.getUint8(offset + 3) == 255) {
        mask.add(y * iconRect.width.ceil() + x);
      }
    }
  }
  expect(
    mask.length,
    greaterThan(8),
    reason: 'The real Material icon must be visible, not a missing font.',
  );
  return _Glyph(mask, iconRect.width.ceil());
}

/// The opaque foreground pixels of one painted icon, row-major in its box.
class _Glyph {
  const _Glyph(this.pixels, this.width);
  final Set<int> pixels;
  final int width;

  /// The pixels of [area] and their eight neighbours.
  Set<int> around(Iterable<int> area) {
    final result = <int>{};
    for (final pixel in area) {
      final x = pixel % width;
      for (final dy in const [-1, 0, 1]) {
        for (final dx in const [-1, 0, 1]) {
          if (x + dx < 0 || x + dx >= width) continue;
          result.add(pixel + dy * width + dx);
        }
      }
    }
    return result;
  }
}

/// The emblem stays painted as in [reference]: most of its pixels keep the
/// foreground colour (a selection overlay drawn over the icon removes them),
/// and the frames differ only on the rim of the glyph they share. The rim is
/// anti-aliased: its colour blends with the animated chip surface, and the
/// font rasteriser of the host (CoreText on macOS, DirectWrite on Windows)
/// shades it differently, so whether a rim pixel is within the colour
/// tolerance is not stable across frames.
Matcher _keepsGlyph(_Glyph reference) => _KeepsGlyph(reference);

class _KeepsGlyph extends Matcher {
  const _KeepsGlyph(this.reference);
  final _Glyph reference;

  String? _problem(Object? item) {
    if (item is! _Glyph || item.width != reference.width) {
      return 'is not a glyph of the same box';
    }
    final common = reference.pixels.intersection(item.pixels);
    if (common.length * 10 < reference.pixels.length * 7) {
      return 'keeps ${common.length} of the ${reference.pixels.length} '
          'reference glyph pixels';
    }
    final rim = item.around(common);
    final changed = reference.pixels.union(item.pixels).difference(common);
    final outside = changed.where((pixel) => !rim.contains(pixel)).length;
    if (outside > 0) {
      return 'differs at $outside pixels away from the rim of the shared glyph';
    }
    return null;
  }

  @override
  bool matches(Object? item, Map<dynamic, dynamic> matchState) =>
      _problem(item) == null;

  @override
  Description describe(Description description) => description.add(
    'the reference glyph, up to its anti-aliased rim '
    '(${reference.pixels.length} pixels)',
  );

  @override
  Description describeMismatch(
    Object? item,
    Description mismatchDescription,
    Map<dynamic, dynamic> matchState,
    bool verbose,
  ) => mismatchDescription.add(_problem(item) ?? '');
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() async {
    final bytes = await materialIconsFont().readAsBytes();
    final loader = FontLoader('MaterialIcons')
      ..addFont(Future.value(ByteData.sublistView(bytes)));
    await loader.load();
  });

  for (final size in [const Size(900, 800), const Size(1440, 900)]) {
    for (final mode in [ThemeMode.light, ThemeMode.dark]) {
      testWidgets(
        'settings category emblems remain painted through selection, hover and rebuild at $size/$mode',
        (tester) async {
          tester.view.physicalSize = size;
          tester.view.devicePixelRatio = 1;
          addTearDown(tester.view.resetPhysicalSize);
          addTearDown(tester.view.resetDevicePixelRatio);
          final app = _SettingsController(mode);
          addTearDown(app.dispose);
          final boundaryKey = GlobalKey();
          await tester.pumpWidget(
            RepaintBoundary(
              key: boundaryKey,
              child: FuzeVpnApp(controller: app),
            ),
          );
          await tester.pumpAndSettle();
          final mouse = await tester.createGesture(
            kind: PointerDeviceKind.mouse,
          );
          await mouse.addPointer(location: Offset.zero);
          addTearDown(mouse.removePointer);
          for (final category in <({String name, IconData icon})>[
            (name: 'general', icon: Icons.palette_outlined),
            (name: 'connection', icon: Icons.sync_outlined),
            (name: 'privacy', icon: Icons.shield_outlined),
            (name: 'updates', icon: Icons.system_update_alt),
          ]) {
            // Start with this emblem unselected and without an active ink ripple.
            final other = category.name == 'general' ? 'connection' : 'general';
            tester.widget<ChoiceChip>(_category(other)).onSelected!(true);
            await tester.pumpAndSettle();
            final baseline = await _paintedGlyph(
              tester,
              boundaryKey,
              category.name,
              category.icon,
            );
            tester.widget<ChoiceChip>(_category(category.name)).onSelected!(
              true,
            );
            for (final milliseconds in [0, 16, 35, 70, 180]) {
              app.rebuildFromObservation();
              await tester.pump(Duration(milliseconds: milliseconds));
              final frame = await _paintedGlyph(
                tester,
                boundaryKey,
                category.name,
                category.icon,
              );
              expect(
                frame,
                _keepsGlyph(baseline),
                reason:
                    '${category.name}: glyph changed during selection frame $milliseconds',
              );
            }
            await mouse.moveTo(tester.getCenter(_category(category.name)));
            for (final milliseconds in [16, 100, 200]) {
              app.rebuildFromObservation();
              await tester.pump(Duration(milliseconds: milliseconds));
              expect(
                await _paintedGlyph(
                  tester,
                  boundaryKey,
                  category.name,
                  category.icon,
                ),
                _keepsGlyph(baseline),
                reason:
                    '${category.name}: glyph changed during hover/observation',
              );
            }
            await mouse.moveTo(Offset.zero);
            tester.widget<ChoiceChip>(_category(other)).onSelected!(true);
            for (final milliseconds in [0, 16, 70, 180]) {
              await tester.pump(Duration(milliseconds: milliseconds));
              expect(
                await _paintedGlyph(
                  tester,
                  boundaryKey,
                  category.name,
                  category.icon,
                ),
                _keepsGlyph(baseline),
                reason: '${category.name}: glyph changed during deselection',
              );
            }
          }
          expect(tester.takeException(), isNull);
          await tester.pumpWidget(const SizedBox.shrink());
        },
      );
    }
  }
}
