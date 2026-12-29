#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run the pinned SDK's own configuration reader with an in-memory global
# preference and environment. No user settings are read or changed.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
sdk="${FUZE_TOOLCHAIN:-$root/.toolchain}/flutter"
work="$(mktemp -d "${TMPDIR:-/tmp}/fuzevpn-features.XXXXXX")"
trap 'rm -rf "$work"' EXIT

cat > "$work/features.dart" <<'DART'
import 'dart:io';
import 'package:flutter_tools/src/base/config.dart';
import 'package:flutter_tools/src/base/logger.dart';
import 'package:flutter_tools/src/base/platform.dart';
import 'package:flutter_tools/src/features.dart';
import 'package:flutter_tools/src/flutter_features_config.dart';
import 'package:flutter_tools/src/flutter_manifest.dart';

void main(List<String> arguments) {
  final global = Config.test()..setValue('enable-macos-arm64-only', true);
  final mac = FakePlatform(
    operatingSystem: 'macos',
    environment: {'FLUTTER_MACOS_ARM64_ONLY': 'true'},
  );
  bool? armOnly(FlutterManifest? manifest) => FlutterFeaturesConfig(
    globalConfig: global,
    platform: mac,
    projectManifest: manifest,
  ).isEnabled(macOSArm64Only);
  final project = FlutterManifest.createFromString(
    File(arguments.single).readAsStringSync(),
    logger: BufferLogger.test(),
  );
  if (armOnly(null) != true || armOnly(project) != false) {
    throw StateError('The project must override the arm64-only preference.');
  }
}
DART
"$sdk/bin/cache/dart-sdk/bin/dart" --packages="$sdk/packages/flutter_tools/.dart_tool/package_config.json" \
  "$work/features.dart" "$root/pubspec.yaml"
