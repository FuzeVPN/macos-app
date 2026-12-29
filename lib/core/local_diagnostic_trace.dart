// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'diagnostic_log.dart';
import 'diagnostic_trace_vocabulary.dart';
import 'diagnostics_models.dart';
import 'platform_features.dart';
import 'runtime_storage_diagnostics.dart';

/// Reads the two fixed application trace files for a local diagnostic export.
/// File contents are untrusted: only the application's closed trace vocabulary
/// and bounded numbers become structured events. Paths and raw text never do.
/// The caller supplies the collection deadline; this reader never writes files.
class LocalDiagnosticTrace {
  LocalDiagnosticTrace._();

  static const maximumBytes = 256 * 1024;
  static const maximumEvents = 1024;

  static Future<Map<String, Object?>> collect({
    String? path,
    Iterable<String> currentLines = const [],
    bool includePersisted = true,
  }) async {
    final events = <Map<String, Object?>>[];
    var status = 'absent';
    var truncated = false;
    var discarded = 0;
    var remainingBytes = maximumBytes;
    final sourcePath = includePersisted ? path ?? DiagnosticLog.filePath : null;

    void acceptLine(String line) {
      if (line.isEmpty) return;
      final event = _parse(line);
      if (event == null) {
        discarded++;
        status = 'rejected';
      } else {
        if (!includePersisted && status == 'absent') status = 'ok';
        events.add(event);
      }
    }

    if (sourcePath != null) {
      // The newest file gets the byte budget first; a rotation can still supply
      // the previous incident when the current file is short or absent.
      for (final candidate in [sourcePath, '$sourcePath.previous']) {
        try {
          final type = await FileSystemEntity.type(
            candidate,
            followLinks: false,
          );
          if (type == FileSystemEntityType.notFound) continue;
          if (type != FileSystemEntityType.file ||
              !await _plainParents(File(candidate).absolute.parent)) {
            status = 'rejected';
            continue;
          }
          if (remainingBytes == 0) {
            truncated = true;
            continue;
          }
          final file = await File(candidate).open();
          try {
            final length = await file.length();
            final offset = math.max(0, length - remainingBytes);
            await file.setPosition(offset);
            final requestedBytes = math.min(length, remainingBytes);
            final bytes = await file.read(requestedBytes);
            remainingBytes -= bytes.length;
            truncated = truncated || offset != 0;
            // A file shrinking during collection is explicit, not silently a
            // complete observation. Never retain a partial UTF-8 sequence.
            if (bytes.length != requestedBytes) {
              truncated = true;
            }
            var text = utf8.decode(bytes);
            if (offset != 0) {
              final newline = text.indexOf('\n');
              text = newline < 0 ? '' : text.substring(newline + 1);
              discarded++;
            }
            if (status == 'absent') status = 'ok';
            for (final line in const LineSplitter().convert(text)) {
              acceptLine(line);
            }
          } finally {
            await file.close();
          }
        } on FormatException {
          status = 'rejected';
          discarded++;
        } on FileSystemException {
          if (status != 'rejected') status = 'read_failed';
        }
      }
    }

    // This queue is bounded independently of the injected iterable. Preserve
    // only its latest lines without constructing an unbounded intermediate list.
    final recent = <String>[];
    for (final line in currentLines) {
      recent.add(line);
      if (recent.length > maximumEvents) {
        recent.removeAt(0);
        truncated = true;
        discarded++;
      }
    }
    for (final line in recent) {
      acceptLine(line);
    }

    final unique = <String, Map<String, Object?>>{};
    for (final event in events) {
      unique[jsonEncode(event)] = event;
    }
    final ordered = unique.values.toList()
      ..sort((a, b) {
        final timestamp = (a['timestamp'] as String).compareTo(
          b['timestamp'] as String,
        );
        return timestamp != 0
            ? timestamp
            : jsonEncode(a).compareTo(jsonEncode(b));
      });
    if (ordered.length > maximumEvents) {
      final dropped = ordered.length - maximumEvents;
      ordered.removeRange(0, dropped);
      discarded += dropped;
      truncated = true;
    }
    return {
      'status': status,
      'truncated': truncated,
      'discarded_lines': discarded,
      'events': ordered,
    };
  }

  static Future<bool> _plainParents(Directory directory) async {
    for (var depth = 0; depth < 64; depth++) {
      if (await FileSystemEntity.type(directory.path, followLinks: false) !=
          FileSystemEntityType.directory) {
        return false;
      }
      final parent = directory.parent;
      if (parent.path == directory.path) return true;
      directory = parent;
    }
    return false;
  }

  static final _timestamp = RegExp(
    r'^20[0-9]{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$',
  );

  static Map<String, Object?>? _parse(String line) {
    if (line.length > 2048) return null;
    final parts = line.split(' ');
    if (parts.length < 3 || !_timestamp.hasMatch(parts.first)) return null;
    final values = <String, Object?>{'timestamp': parts.first};
    for (final part in parts.skip(1)) {
      final separator = part.indexOf('=');
      if (separator <= 0 || separator != part.lastIndexOf('=')) return null;
      final key = part.substring(0, separator);
      final value = part.substring(separator + 1);
      if (values.containsKey(key)) return null;
      if (DiagnosticTraceVocabulary.identifiers.containsKey(key)) {
        if (!DiagnosticTraceVocabulary.accepts(key, value)) return null;
        values[key] = value;
      } else if (key == DiagnosticTraceVocabulary.serverRequestIdField) {
        if (!DiagnosticTraceVocabulary.serverRequestId.hasMatch(value)) {
          return null;
        }
        values[key] = value;
      } else {
        if (!RegExp(r'^-?\d{1,11}$').hasMatch(value)) return null;
        final number = int.parse(value);
        if (!DiagnosticTraceVocabulary.inRange(key, number)) return null;
        values[key] = number;
      }
    }
    // Free of any closed list, the reference stays in the trace file.
    values.remove(DiagnosticTraceVocabulary.serverRequestIdField);
    return sanitizeEvent(values);
  }

  /// The event as the complete diagnostic carries it, or null when it stays in
  /// the local trace. A report that can be sent keeps to the closed version-1
  /// support vocabulary: its server refuses a whole report for one other word.
  /// Without delivery ([PlatformFeatures.diagnosticReports]), the document is
  /// read as it is and keeps the exact local words.
  static Map<String, Object?>? supportEvent(Map<Object?, Object?> input) {
    final event = sanitizeEvent(input);
    if (event == null || event['area'] == 'amneziawg') return null;
    if (!PlatformFeatures.diagnosticReports) return event;
    event.updateAll((field, value) => _reportWords[field]?[value] ?? value);
    if (event['event'] == DiagnosticTraceVocabulary.redacted ||
        event['area'] == DiagnosticTraceVocabulary.redacted ||
        _unreportedEvents.contains(event['event'])) {
      return null;
    }
    event.removeWhere(
      (field, value) =>
          field == 'os_error' ||
          (_unreportedWords[field]?.contains(value) ?? false),
    );
    return event;
  }

  /// Local words that have an equivalent in the version-1 vocabulary.
  static final _reportWords = <String, Map<String, String>>{
    'area': {'app': 'runtime_state'},
    'event': {
      'device_binding_failed': 'failed',
      'discarded': 'skipped',
      'finished': 'completed',
      'native_connect_cancelled': 'cancelled',
      'openvpn_profile_release_completed': 'completed',
      'openvpn_profile_release_failed': 'failed',
      'openvpn_profile_release_started': 'started',
      'profile_pending_exhausted': 'failed',
      'profile_read_failed': 'failed',
      'profile_revocation_failed': 'failed',
      'uncaught_error': 'error',
    },
    'stage': {
      for (final stage in runtimeStorageStages) stage: 'storage',
      for (final stage in secureStoreStages) stage: 'storage',
      for (final stage in DiagnosticTraceVocabulary.firewallStages)
        stage: 'guard_verify',
      'device_binding_storage': 'stored_device_binding',
      'openvpn_native_exception': 'tunnel_start',
      'preferences_ipv4_only': 'preferences_security',
    },
    'code': {
      for (final code in [
        'tunnel_active',
        ...macOSExtensionTraceCodes,
        ...nativeTunnelTraceCodes,
      ])
        code: diagnosticCode(code),
      'connection_cancelled': 'cancelled',
      'diagnostic_cancelled': 'cancelled',
    },
  };

  /// Steps that no version-1 event describes.
  static const _unreportedEvents = {
    'openvpn_profile_release_required',
    'profile_pending_wait',
    'stopped_outside_app',
  };

  /// Local words without a version-1 equivalent: the event goes without them.
  static final _unreportedWords = <String, Set<String>>{
    'stage': {
      DiagnosticTraceVocabulary.redacted,
      ...DiagnosticTraceVocabulary.macOSFailureStages,
      'amneziawg_profile_refresh',
      'extension_uninstall',
      'flutter_framework',
      'platform_dispatcher',
      'preferences_menu_bar_icon',
      'server_authorization',
    },
    'code': {
      DiagnosticTraceVocabulary.redacted,
      ...deviceEnrollmentTraceCodes,
      'check',
      'prepare',
      'install',
      'discard',
      'installed',
      'portable',
      'idle',
      'checking',
      'downloading',
      'installing',
      'launched',
      'error',
      'disabled_for_testing',
      'noupdate',
      'disabledfortesting',
    },
    'error_kind': {DiagnosticTraceVocabulary.redacted},
    'reason': {
      DiagnosticTraceVocabulary.redacted,
      ...DiagnosticLog.serverAuthorizationReasons,
    },
  };

  /// Revalidate events including queued reports read from disk.
  static Map<String, Object?>? sanitizeEvent(Map<Object?, Object?> input) {
    final rawTimestamp = input['timestamp'];
    if (rawTimestamp is! String || !_timestamp.hasMatch(rawTimestamp)) {
      return null;
    }
    final timestamp = DateTime.tryParse(rawTimestamp);
    if (timestamp == null ||
        !timestamp.isUtc ||
        timestamp.toIso8601String().substring(0, 19) !=
            rawTimestamp.substring(0, 19)) {
      return null;
    }
    if (input['area'] == null || input['event'] == null) return null;
    for (final entry in input.entries) {
      final key = entry.key;
      final value = entry.value;
      if (key == 'timestamp') continue;
      if (key is! String) return null;
      final accepted = switch (value) {
        String() => DiagnosticTraceVocabulary.accepts(key, value),
        int() => DiagnosticTraceVocabulary.inRange(key, value),
        _ => false,
      };
      if (!accepted) return null;
    }
    // Fixed insertion order deduplicates the same event even when an injected
    // file has reordered its fields.
    return {
      'timestamp': timestamp.toIso8601String(),
      for (final key in [
        ...DiagnosticTraceVocabulary.identifiers.keys,
        ...DiagnosticTraceVocabulary.numbers.keys,
      ])
        if (input.containsKey(key)) key: input[key],
    };
  }
}
