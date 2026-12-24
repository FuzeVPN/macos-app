// SPDX-License-Identifier: MPL-2.0
@TestOn('windows')
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/system_idna.dart';

// A file of its own: the library is opened once for the life of the process.
void main() {
  test('Windows 10 sans icu.dll accepte aussi les noms internationalisés', () {
    final [first, ...others] = SystemIdna.windowsLibraries;
    expect(first, 'icu.dll');
    SystemIdna.windowsLibraries = ['absent-$first', ...others];

    for (final (text, name, shown) in [
      ('münchen.de', 'xn--mnchen-3ya.de', 'münchen.de'),
      ('пример.рф', 'xn--e1afmkfd.xn--p1ai', 'пример.рф'),
      ('xn--mnchen-3ya.de', 'xn--mnchen-3ya.de', 'münchen.de'),
    ]) {
      final domain = SplitTunnelDomain.tryParse(text);
      expect(domain?.name, name, reason: text);
      expect(domain?.displayName, shown, reason: text);
    }
  });
}
