// SPDX-License-Identifier: MPL-2.0
import 'dart:ffi' show Abi;

import 'package:flutter/services.dart';

import '../brand_config.dart';
import 'platform_features.dart';
import 'windows_update_models.dart';

/// The native layer downloads and verifies the package; no path is exposed.
class WindowsUpdateBridge {
  const WindowsUpdateBridge();
  static const _channel = MethodChannel('fuzevpn/update');

  /// macOS has no in-app updater (PlatformFeatures.inAppUpdates): the
  /// environment is known without asking the runner. The application bundle
  /// with its network extension is always an installation whose VPN outlives
  /// the interface, as with the Windows installer; the build number field
  /// only satisfies the shared model and is never compared on macOS.
  static WindowsUpdateEnvironment macOSEnvironment() =>
      WindowsUpdateEnvironment(
        version: WindowsUpdateVersion.parse(BrandConfig.appVersion),
        windowsBuild: 1,
        arch: Abi.current() == Abi.macosArm64 ? 'arm64' : 'x64',
        installationMode: WindowsInstallationMode.installed,
      );

  Future<WindowsUpdateEnvironment> getEnvironment() async {
    if (PlatformFeatures.isMacOS) return macOSEnvironment();
    final value = await _channel.invokeMapMethod<Object?, Object?>(
      'getEnvironment',
    );
    if (value == null) {
      throw const FormatException('Missing Windows update environment.');
    }
    return WindowsUpdateEnvironment.fromMap(value);
  }

  Future<String> prepareUpdate(WindowsUpdateRelease release) async {
    final token = await _channel.invokeMethod<String>('prepareUpdate', {
      'download_url': release.downloadUrl.toString(),
      'sha256': release.sha256,
      'version': release.version.toString(),
      'package': release.package.name,
    });
    if (token == null ||
        token.isEmpty ||
        token.length > 1024 ||
        token.codeUnits.any((unit) => unit <= 32 || unit == 127)) {
      throw const WindowsUpdateFailure('update_not_prepared');
    }
    return token;
  }

  Future<void> installUpdate(String token) =>
      _channel.invokeMethod<void>('installUpdate', {'token': token});

  /// The portable helper can replace the app only after this process exits.
  /// A reply while the app is running means that the helper has stopped.
  Future<void> waitForPortableExit({required bool cancel}) =>
      _channel.invokeMethod<void>('waitForPortableExit', {'cancel': cancel});

  Future<void> discardUpdate(String token) =>
      _channel.invokeMethod<void>('discardUpdate', {'token': token});
}
