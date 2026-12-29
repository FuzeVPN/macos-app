// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

/// Runs the shared desktop contracts in macOS and Windows modes. The
/// channels are mocked; the real macOS runner has its own native tests.
void desktopPlatforms(void Function() tests) {
  for (final host in const [HostPlatform.macos, HostPlatform.windows]) {
    group(host == HostPlatform.macos ? 'macOS' : 'Windows', () {
      setUp(() => withHostPlatform(host));
      tests();
    });
  }
}

/// Switches the platform mode for the current test only.
void withHostPlatform(HostPlatform host) {
  final previous = PlatformFeatures.debugOverride;
  PlatformFeatures.debugOverride = host;
  addTearDown(() => PlatformFeatures.debugOverride = previous);
}

/// Records outgoing calls to a desktop bridge and replies with null.
List<MethodCall> captureChannelCalls(String name) {
  final channel = MethodChannel(name);
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final calls = <MethodCall>[];
  messenger.setMockMethodCallHandler(channel, (call) async {
    calls.add(call);
    return null;
  });
  addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  return calls;
}
