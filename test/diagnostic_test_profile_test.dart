// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/diagnostic_log.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/desktop_platforms.dart';

void main() {
  testWidgets('a queued write finishes without another pump', (tester) async {
    await DiagnosticLog.record(area: 'trace_test', event: 'widget_write');
    await tester.runAsync(() async {
      await DiagnosticLog.flush().timeout(const Duration(seconds: 5));
      final file = File(DiagnosticLog.debugFilePathOverride!);
      expect(await file.readAsString(), contains('event=widget_write'));
    });
  });

  desktopPlatforms(() {
    test(
      'a real diagnostic write stays in this suite’s temporary file',
      () async {
        final path = DiagnosticLog.debugFilePathOverride;
        expect(path, isNotNull);
        final file = File(path!);
        expect(file.parent.parent.uri, Directory.systemTemp.uri);
        expect(
          file.parent.uri.pathSegments,
          contains(startsWith('fuzevpn-suite-')),
        );
        expect(DiagnosticLog.filePath, path);
        final marker = PlatformFeatures.isMacOS
            ? 'profile_marker_macos'
            : 'profile_marker_windows';
        await DiagnosticLog.record(area: 'trace_test', event: marker);
        await DiagnosticLog.flush();
        expect(await file.readAsString(), contains('event=$marker'));
      },
    );
  });
}
