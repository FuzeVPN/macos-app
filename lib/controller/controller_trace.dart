// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import '../core/diagnostic_log.dart';

/// Controller steps recorded in the local diagnostic trace. Shared by
/// [AppController] and its collaborators; never awaited, never throws.
void traceControllerPhase(
  String area,
  String stage,
  String event, {
  String? code,
  int? durationMs,
}) {
  unawaited(
    DiagnosticLog.record(
      area: area,
      event: event,
      stage: stage,
      code: code,
      durationMs: durationMs,
    ),
  );
}

void traceControllerFailure(
  String area,
  String stage,
  Object error, {
  String event = 'failed',
  int? durationMs,
}) {
  unawaited(
    DiagnosticLog.recordFailure(
      area: area,
      event: event,
      error: error,
      stage: stage,
      durationMs: durationMs,
    ),
  );
}

/// Reads an optional value: a failure is traced and reads as null.
Future<T?> traceOptionalLoad<T>(
  Future<T> action, {
  required String stage,
  String area = 'startup',
}) async {
  final clock = Stopwatch()..start();
  traceControllerPhase(area, stage, 'begin');
  try {
    final value = await action;
    traceControllerPhase(
      area,
      stage,
      'completed',
      durationMs: clock.elapsedMilliseconds,
    );
    return value;
  } catch (error) {
    traceControllerFailure(
      area,
      stage,
      error,
      durationMs: clock.elapsedMilliseconds,
    );
    return null;
  }
}
