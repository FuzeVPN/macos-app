// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/foundation.dart' show listEquals;

import '../core/models.dart';
import 'app_localizations.dart';
import 'text_folding.dart';

/// Keep the identity and the untranslated facts in a notification. A language
/// change alone must not retire it, but a switch to a namesake must.
typedef LocationName = ({
  String id,
  String title,
  String city,
  String countryCode,
  bool shared,
});

extension LocationNameText on LocationName {
  String description(AppStrings strings) =>
      '$title, $city, ${strings.countryName(countryCode)}';

  String label(AppStrings strings) => shared ? description(strings) : title;
}

/// One index for the full catalogue, before sorting and filtering the list.
/// The same name is used on the connection page and in the menu bar.
class LocationNames {
  LocationNames(List<Location> catalogue)
    : _catalogue = List.unmodifiable(catalogue);

  final List<Location> _catalogue;
  late final _sharedNames = _indexSharedNames();

  bool matches(List<Location> catalogue) => listEquals(_catalogue, catalogue);

  LocationName name(Location item) {
    final shared = _sharedNames[item.id];
    return (
      id: item.id,
      title: shared ?? item.displayName,
      city: item.city,
      countryCode: item.countryCode,
      shared: shared != null,
    );
  }

  Map<String, String> _indexSharedNames() {
    final names = <String, List<Location>>{};
    for (final item in _catalogue) {
      (names[foldForSearch(item.displayName.trim())] ??= []).add(item);
    }
    final labels = <String, String>{};
    for (final MapEntry(key: base, value: matches) in names.entries) {
      if (matches.length == 1) continue;
      final cities = <(String, String), List<Location>>{};
      for (final item in matches) {
        final key = (
          foldForSearch(item.city.trim()),
          item.countryCode.trim().toUpperCase(),
        );
        (cities[key] ??= []).add(item);
      }
      // The service can already publish "X #1", even several times. Reserve
      // every published name before numbering any group, including nested
      // names such as "X #1 #1". Reuse the same free numbers in each city.
      final numbers = <int>[];
      var next = 1;
      for (final group in cities.values) {
        // Number same-city servers independently of favorite or recent order.
        // The identifier itself never appears in the label.
        group.sort((a, b) => a.id.compareTo(b.id));
        while (group.length > 1 && numbers.length < group.length) {
          if (!names.containsKey('$base #$next')) numbers.add(next);
          next++;
        }
        for (var index = 0; index < group.length; index++) {
          final item = group[index];
          labels[item.id] = group.length == 1
              ? item.displayName
              : '${item.displayName.trim()} #${numbers[index]}';
        }
      }
    }
    return labels;
  }
}
