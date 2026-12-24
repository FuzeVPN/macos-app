// SPDX-License-Identifier: MPL-2.0
import 'dart:ffi';
import 'dart:io';

import 'package:flutter/foundation.dart' show visibleForTesting;

/// `UIDNAInfo` of ICU (unicode/uidna.h).
final class _IdnaInfo extends Struct {
  @Int16()
  external int size;
  @Int8()
  external int transitionalDifferent;
  @Int8()
  external int reserved;
  @Uint32()
  external int errors;
  @Int32()
  external int reserved2;
  @Int32()
  external int reserved3;
}

typedef _ConvertNative =
    Int32 Function(
      Pointer<Void>,
      Pointer<Uint16>,
      Int32,
      Pointer<Uint16>,
      Int32,
      Pointer<_IdnaInfo>,
      Pointer<Int32>,
    );
typedef _Convert =
    int Function(
      Pointer<Void>,
      Pointer<Uint16>,
      int,
      Pointer<Uint16>,
      int,
      Pointer<_IdnaInfo>,
      Pointer<Int32>,
    );

/// Internationalized domain labels as every browser reads them (UTS #46,
/// nontransitional), converted by the ICU library of the system: invisible
/// characters removed, accents composed, fullwidth letters mapped, and what
/// no domain can contain refused. Dart has no Unicode normalization.
abstract final class SystemIdna {
  // Taken from the running system, whatever platform the tests simulate, and
  // by its full path: never from the folder of the application.
  static final DynamicLibrary? _icu = _openFirst(
    Platform.isWindows
        ? [
            for (final name in windowsLibraries)
              '${Platform.environment['SystemRoot']}\\System32\\$name',
          ]
        : const ['/usr/lib/libicucore.A.dylib'],
  );

  /// Windows 10 before version 1903 has icuuc.dll only.
  @visibleForTesting
  static List<String> windowsLibraries = const ['icu.dll', 'icuuc.dll'];

  static final DynamicLibrary _runtime = Platform.isWindows
      ? DynamicLibrary.open('ucrtbase.dll')
      : DynamicLibrary.process();
  static final _allocate = _runtime
      .lookupFunction<
        Pointer<Void> Function(Size, Size),
        Pointer<Void> Function(int, int)
      >('calloc');
  static final _free = _runtime
      .lookupFunction<
        Void Function(Pointer<Void>),
        void Function(Pointer<Void>)
      >('free');
  static final _toAscii = _icu?.lookupFunction<_ConvertNative, _Convert>(
    'uidna_nameToASCII',
  );
  static final _toUnicode = _icu?.lookupFunction<_ConvertNative, _Convert>(
    'uidna_nameToUnicode',
  );

  /// The converter, kept for the life of the process.
  static final Pointer<Void> _idna = _openIdna();

  static DynamicLibrary? _openFirst(List<String> paths) {
    for (final path in paths) {
      try {
        final library = DynamicLibrary.open(path);
        if (const [
          'uidna_openUTS46',
          'uidna_nameToASCII',
          'uidna_nameToUnicode',
        ].every(library.providesSymbol)) {
          return library;
        }
      } on ArgumentError {
        continue;
      }
    }
    return null;
  }

  static Pointer<Void> _openIdna() {
    final open = _icu
        ?.lookupFunction<
          Pointer<Void> Function(Uint32, Pointer<Int32>),
          Pointer<Void> Function(int, Pointer<Int32>)
        >('uidna_openUTS46');
    if (open == null) return nullptr;
    final error = _allocate(1, sizeOf<Int32>()).cast<Int32>();
    if (error == nullptr) return nullptr;
    // STD3 rules, Bidi, ContextJ, nontransitional both ways, ContextO.
    const options = 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40;
    final idna = open(options, error);
    final failed = error.value > 0;
    _free(error.cast());
    return failed ? nullptr : idna;
  }

  static String? _convert(String label, _Convert? convert) {
    const capacity = 256;
    if (convert == null ||
        _idna == nullptr ||
        label.isEmpty ||
        label.length > capacity) {
      return null;
    }
    // UIDNAInfo, UErrorCode, then the input and the output, all zeroed.
    final block = _allocate(
      1,
      sizeOf<_IdnaInfo>() + sizeOf<Int32>() + 2 * capacity * sizeOf<Uint16>(),
    );
    if (block == nullptr) return null;
    try {
      final info = block.cast<_IdnaInfo>()..ref.size = sizeOf<_IdnaInfo>();
      final error = (info + 1).cast<Int32>();
      final input = (error + 1).cast<Uint16>()
        ..asTypedList(label.length).setAll(0, label.codeUnits);
      final output = input + capacity;
      final length = convert(
        _idna,
        input,
        label.length,
        output,
        capacity,
        info,
        error,
      );
      // ICU also returns a text for a label that it refuses.
      if (error.value > 0 ||
          info.ref.errors != 0 ||
          length <= 0 ||
          length > capacity) {
        return null;
      }
      final text = String.fromCharCodes(output.asTypedList(length));
      return text.contains('.') ? null : text;
    } finally {
      _free(block);
    }
  }

  /// The ASCII form of one label, lowercase; null when it is not valid.
  static String? toAscii(String label) {
    final lower = label.toLowerCase();
    if (label.codeUnits.any((unit) => unit >= 0x80)) {
      return _convert(label, _toAscii);
    }
    // Plain names keep the service labels (_service) that IDNA refuses. An
    // A-label must be the one ICU would give for the name it stands for.
    if (!lower.startsWith('xn--')) return lower;
    return _convert(lower, _toAscii) == lower ? lower : null;
  }

  /// The Unicode form of an A-label; null when it stands for no valid name.
  static String? toUnicode(String label) => _convert(label, _toUnicode);
}
