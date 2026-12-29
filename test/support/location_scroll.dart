// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

/// A row beyond the location viewport may not have been built yet.
/// Target the directory itself, inside the shell's notice scroll view.
Future<void> revealLocationRow(WidgetTester tester, Finder row) async {
  final search = find.byKey(const ValueKey('location-search'));
  final scroll = Scrollable.of(tester.element(search));
  await tester.scrollUntilVisible(
    row,
    240,
    scrollable: find.byWidget(scroll.widget),
  );
  await tester.pumpAndSettle();
}
