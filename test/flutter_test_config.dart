// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/diagnostic_log.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

/// The shared tests check the behaviour common with Windows whatever the
/// host, macOS included: every test starts in Windows mode.
/// test/support/desktop_platforms.dart runs a group in both modes, and
/// test/macos_mode_test.dart turns the macOS adaptations on.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  PlatformFeatures.debugOverride = HostPlatform.windows;
  // This hook registers tests. They run after testMain returns, so a finally
  // around testMain would restore the real profile too early.
  final directory = Directory.systemTemp.createTempSync('fuzevpn-suite-');
  final previous = DiagnosticLog.debugFilePathOverride;
  final previousZone = DiagnosticLog.debugWriterZone;
  final path = '${directory.path}${Platform.pathSeparator}diagnostic.log';
  DiagnosticLog.debugFilePathOverride = path;
  // The writer uses real file I/O. Let it finish even after a widget test's
  // fake clock and microtask queue have stopped.
  DiagnosticLog.debugWriterZone = Zone.current;
  tearDownAll(() async {
    try {
      expect(DiagnosticLog.debugFilePathOverride, path);
      await DiagnosticLog.flush();
    } finally {
      DiagnosticLog.debugFilePathOverride = previous;
      DiagnosticLog.debugWriterZone = previousZone;
      await directory.delete(recursive: true);
    }
  });
  await testMain();
}
