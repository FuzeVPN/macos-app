// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

/// The source of the AppController and of every collaborator it was split
/// into: lib/app_controller.dart, every part it declares
/// (lib/controller/*_flow.dart, diagnostic_integration.dart), then every
/// other library under lib/controller/ (AppPreferences, DeviceRegistry,
/// LocationMigrationTracker, AccountSession, the trace helpers). A source
/// check therefore still sees code that moved into a part or into one of
/// those collaborator classes.
///
/// The library and its parts come first, in declaration order, so the first
/// occurrence of a text the controller itself contains is unchanged.
String controllerLibrarySource() {
  final library = File('lib/app_controller.dart').readAsStringSync();
  final partPaths = [
    for (final match in RegExp(
      r"^part '([^']+)';",
      multiLine: true,
    ).allMatches(library))
      'lib/${match[1]}',
  ];
  if (partPaths.isEmpty) {
    throw StateError('lib/app_controller.dart has no parts');
  }
  final collaboratorPaths =
      [
          for (final entity in Directory('lib/controller').listSync())
            if (entity is File && entity.path.endsWith('.dart'))
              'lib/controller/${entity.uri.pathSegments.last}',
        ]
        ..removeWhere(partPaths.contains)
        ..sort();
  // Every collaborator the controller imports must be part of the source.
  for (final match in RegExp(
    r"^import '(controller/[^']+)';",
    multiLine: true,
  ).allMatches(library)) {
    final path = 'lib/${match[1]}';
    if (!collaboratorPaths.contains(path)) {
      throw StateError('$path is imported but not read');
    }
  }
  if (collaboratorPaths.isEmpty) {
    throw StateError('lib/controller/ has no collaborator library');
  }
  return [
    library,
    for (final path in [...partPaths, ...collaboratorPaths])
      File(path).readAsStringSync(),
  ].join('\n');
}
