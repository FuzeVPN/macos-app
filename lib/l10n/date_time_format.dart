// SPDX-License-Identifier: MPL-2.0
import 'dart:ui' show Locale;

import 'package:intl/date_symbol_data_local.dart';
import 'package:intl/intl.dart';

Future<void> initializeAppDateFormatting() => initializeDateFormatting();

// Script tags need not have their own Intl data.
String? _dateLocale(Locale locale) {
  final tag = locale.toString();
  if (DateFormat.localeExists(tag)) return tag;
  final language = locale.languageCode;
  return DateFormat.localeExists(language) ? language : null;
}

String _twoDigits(int value) => value.toString().padLeft(2, '0');

String _isoDate(DateTime local) =>
    '${local.year.toString().padLeft(4, '0')}-'
    '${_twoDigits(local.month)}-${_twoDigits(local.day)}';

/// A date including the year, even when the language has no Material catalog.
String formatAppDate(DateTime date, Locale locale) {
  final local = date.toLocal();
  final dataLocale = _dateLocale(locale);
  return dataLocale == null
      ? _isoDate(local)
      : DateFormat.yMMMMd(dataLocale).format(local);
}

String formatAppDateTime(
  DateTime date,
  Locale locale, {
  bool accessible = false,
}) {
  final local = date.toLocal();
  final dataLocale = _dateLocale(locale);
  if (dataLocale == null) {
    return '${_isoDate(local)} ${_twoDigits(local.hour)}:${_twoDigits(local.minute)}';
  }
  return (accessible
          ? DateFormat.yMMMMEEEEd(dataLocale).add_Hm()
          : DateFormat.yMMMMd(dataLocale).add_Hm())
      .format(local);
}
