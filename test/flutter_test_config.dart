// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:fuzevpn_macos/core/platform_features.dart';

/// The shared tests check the behaviour common with Windows whatever the
/// host, macOS included: every test starts in Windows mode.
/// test/support/desktop_platforms.dart runs a group in both modes, and
/// test/macos_mode_test.dart turns the macOS adaptations on.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  PlatformFeatures.debugOverride = HostPlatform.windows;
  await testMain();
}
