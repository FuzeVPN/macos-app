// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_theme.dart';

import 'package:fuzevpn_macos/core/diagnostic_log.dart';

void main() {
  test(
    'diagnostics serialize asynchronous writes and redact unsafe fields',
    () async {
      expect(
        DiagnosticLog.filePath,
        isNotNull,
        reason: 'Use the isolated project test runner.',
      );
      // Other test files run in parallel processes and write to the shared
      // profile log, which can rotate twice during this test; use a private
      // log file so the assertion only sees this test's writes.
      await DiagnosticLog.flush();
      final directory = await Directory.systemTemp.createTemp('fuzevpn-log-');
      final path = '${directory.path}${Platform.pathSeparator}diagnostic.log';
      DiagnosticLog.debugFilePathOverride = path;
      addTearDown(() async {
        await DiagnosticLog.flush();
        DiagnosticLog.debugFilePathOverride = null;
        await directory.delete(recursive: true);
      });
      final file = File(path);
      final writes = <Future<void>>[];
      for (var i = 0; i < 30; i++) {
        writes.add(
          DiagnosticLog.record(
            area: 'audit_test',
            event: 'event_$i',
            code: 'secret with spaces',
          ),
        );
      }
      await Future.wait(writes);
      await DiagnosticLog.flush();
      final content = await file.readAsString();
      for (var i = 0; i < 30; i++) {
        expect(content, contains('event=event_$i code=redacted'));
      }
      expect(content, isNot(contains('secret with spaces')));
    },
  );

  testWidgets('semantic text colors remain readable in both themes', (
    tester,
  ) async {
    for (final theme in [AppTheme.light(), AppTheme.dark()]) {
      late BuildContext context;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme,
          home: Builder(
            builder: (value) {
              context = value;
              return const SizedBox.shrink();
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      final colors = [
        AppTheme.successFor(context),
        AppTheme.warningFor(context),
        theme.colorScheme.error,
      ];
      for (final background in [
        theme.colorScheme.surface,
        theme.colorScheme.surfaceContainerHighest,
        theme.scaffoldBackgroundColor,
      ]) {
        for (final color in colors) {
          final a = color.computeLuminance();
          final b = background.computeLuminance();
          final ratio =
              (a > b ? a + .05 : b + .05) / (a > b ? b + .05 : a + .05);
          expect(
            ratio,
            greaterThanOrEqualTo(4.5),
            reason: '${theme.brightness} $color / $background',
          );
        }
      }
    }
  });
}
