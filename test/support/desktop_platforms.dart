// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

/// Runs the shared desktop contracts in macOS and Windows modes. The
/// channels are mocked; the real macOS runner has its own native tests.
void desktopPlatforms(void Function() tests) {
  for (final host in const [HostPlatform.macos, HostPlatform.windows]) {
    group(host == HostPlatform.macos ? 'macOS' : 'Windows', () {
      setUp(() => withHostPlatform(host));
      tests();
    }, skip: !Platform.isMacOS && !Platform.isWindows);
  }
}

/// Switches the platform mode for the current test only.
void withHostPlatform(HostPlatform host) {
  final previous = PlatformFeatures.debugOverride;
  PlatformFeatures.debugOverride = host;
  addTearDown(() => PlatformFeatures.debugOverride = previous);
}
