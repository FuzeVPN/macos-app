// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:typed_data';

/// Which traffic the listed ranges select.
enum SplitTunnelMode {
  /// Everything uses the VPN except the listed ranges (and, optionally, the
  /// local network).
  exclude,

  /// Only the listed ranges use the VPN.
  include,
}

/// An IPv4 or IPv6 network prefix, normalized so that host bits are zero.
class SplitTunnelRange {
  const SplitTunnelRange._(this.bytes, this.length);

  /// 4 bytes for IPv4, 16 for IPv6, network byte order.
  final Uint8List bytes;
  final int length;

  bool get isIpv6 => bytes.length == 16;
  int get _bits => bytes.length * 8;

  /// Maximum number of ranges per list, matching the native boundary.
  static const maximumCount = 16;

  /// Error keys are French catalogue keys; callers translate them.
  static const invalidError =
      'Saisissez une adresse IP ou une plage CIDR valide.';
  static const reservedError =
      'Cette plage est réservée (boucle locale, multidiffusion ou adresse non routable).';
  static const duplicateError = 'Cette plage figure déjà dans la liste.';
  static const limitError = 'La liste est limitée à 16 plages.';

  /// Parses `address` or `address/length`, zeroing host bits. Returns null
  /// with [error] set to a catalogue key when the text cannot be used.
  static SplitTunnelRange? tryParse(
    String input, {
    void Function(String)? error,
  }) {
    final text = input.trim();
    final slash = text.indexOf('/');
    final addressText = slash < 0 ? text : text.substring(0, slash);
    final lengthText = slash < 0 ? null : text.substring(slash + 1);
    Uint8List? bytes;
    if (addressText.isNotEmpty &&
        !addressText.contains('%') &&
        RegExp(r'^[0-9A-Fa-f:.]+$').hasMatch(addressText)) {
      try {
        bytes = Uint8List.fromList(
          addressText.contains(':')
              ? Uri.parseIPv6Address(addressText)
              : Uri.parseIPv4Address(addressText),
        );
      } on FormatException {
        bytes = null;
      }
    }
    if (bytes == null) {
      error?.call(invalidError);
      return null;
    }
    final bits = bytes.length * 8;
    var length = bits;
    if (lengthText != null) {
      final parsed = RegExp(r'^\d{1,3}$').hasMatch(lengthText)
          ? int.parse(lengthText)
          : null;
      if (parsed == null || parsed > bits) {
        error?.call(invalidError);
        return null;
      }
      length = parsed;
    }
    for (var bit = length; bit < bits; bit++) {
      bytes[bit ~/ 8] &= ~(0x80 >> (bit % 8)) & 0xff;
    }
    final range = SplitTunnelRange._(bytes, length);
    if (length == 0 || _forbidden.any(range.overlaps)) {
      error?.call(reservedError);
      return null;
    }
    return range;
  }

  static final List<SplitTunnelRange> _forbidden = [
    for (final text in const [
      '0.0.0.0/8',
      '127.0.0.0/8',
      '224.0.0.0/4',
      '240.0.0.0/4',
      '::/128',
      '::1/128',
      '::ffff:0:0/96',
      'ff00::/8',
    ])
      _unchecked(text),
  ];

  static SplitTunnelRange _unchecked(String text) {
    final slash = text.indexOf('/');
    final address = text.substring(0, slash);
    return SplitTunnelRange._(
      Uint8List.fromList(
        address.contains(':')
            ? Uri.parseIPv6Address(address)
            : Uri.parseIPv4Address(address),
      ),
      int.parse(text.substring(slash + 1)),
    );
  }

  bool _bit(int index) => (bytes[index ~/ 8] >> (7 - index % 8)) & 1 == 1;

  bool contains(SplitTunnelRange other) {
    if (isIpv6 != other.isIpv6 || length > other.length) return false;
    for (var index = 0; index < length; index++) {
      if (_bit(index) != other._bit(index)) return false;
    }
    return true;
  }

  bool overlaps(SplitTunnelRange other) =>
      contains(other) || other.contains(this);

  /// Canonical text: dotted IPv4, RFC 5952 IPv6, `/length` omitted for hosts.
  @override
  String toString() {
    final address = isIpv6 ? _formatIpv6() : bytes.join('.');
    return length == _bits ? address : '$address/$length';
  }

  /// Always carries the prefix length, as the native boundary expects.
  String get cidr {
    final address = isIpv6 ? _formatIpv6() : bytes.join('.');
    return '$address/$length';
  }

  String _formatIpv6() {
    final groups = [
      for (var index = 0; index < 8; index++)
        (bytes[index * 2] << 8) | bytes[index * 2 + 1],
    ];
    var bestStart = -1;
    var bestLength = 0;
    for (var index = 0; index < 8;) {
      if (groups[index] != 0) {
        index++;
        continue;
      }
      var end = index;
      while (end < 8 && groups[end] == 0) {
        end++;
      }
      if (end - index > bestLength && end - index >= 2) {
        bestStart = index;
        bestLength = end - index;
      }
      index = end;
    }
    final buffer = StringBuffer();
    for (var index = 0; index < 8;) {
      if (index == bestStart) {
        buffer.write('::');
        index += bestLength;
        continue;
      }
      final text = buffer.toString();
      if (text.isNotEmpty && !text.endsWith(':')) buffer.write(':');
      buffer.write(groups[index].toRadixString(16));
      index++;
    }
    return buffer.toString();
  }

  @override
  bool operator ==(Object other) =>
      other is SplitTunnelRange &&
      other.length == length &&
      other.bytes.length == bytes.length &&
      _sameBytes(other.bytes, bytes);

  static bool _sameBytes(Uint8List left, Uint8List right) {
    for (var index = 0; index < left.length; index++) {
      if (left[index] != right[index]) return false;
    }
    return true;
  }

  @override
  int get hashCode => Object.hash(length, Object.hashAll(bytes));
}

/// A domain name; it always covers its subdomains. Kept in the canonical
/// ASCII form the native boundary accepts: lowercase, internationalized
/// labels as `xn--` A-labels, no trailing dot.
class SplitTunnelDomain {
  const SplitTunnelDomain._(this.name);

  final String name;

  /// Maximum number of domains per list, matching the native boundary.
  static const maximumCount = 16;

  /// The entry field accepts addresses, ranges and domains alike.
  static const invalidError =
      'Saisissez une adresse IP, une plage CIDR ou un nom de domaine valide.';
  static const reservedError =
      'Ce nom de domaine est réservé à un usage local.';
  static const duplicateError =
      'Ce domaine, ou un domaine parent, figure déjà dans la liste.';
  static const limitError = 'La liste est limitée à 16 domaines.';

  /// Names resolved locally or never on the Internet (RFC 6761, 6762, 7686,
  /// 8375): the native policy refuses them too.
  static const _reserved = ['localhost', 'local', 'invalid', 'arpa', 'onion'];

  /// Accepts a name, a `*.` wildcard or a pasted address such as
  /// `https://www.example.com:8443/page`. Returns null with [error] set to a
  /// catalogue key when the text is not a usable public name.
  static SplitTunnelDomain? tryParse(
    String input, {
    void Function(String)? error,
  }) {
    var text = input.trim().toLowerCase();
    final scheme = text.indexOf('://');
    if (scheme >= 0) text = text.substring(scheme + 3);
    final end = text.indexOf(RegExp(r'[/?#]'));
    if (end >= 0) text = text.substring(0, end);
    final port = RegExp(r':\d{1,5}$').firstMatch(text);
    if (port != null) text = text.substring(0, port.start);
    // Ideographic and fullwidth full stops separate labels too (IDNA).
    text = text.replaceAll(RegExp('[。．｡]'), '.');
    if (text.startsWith('*.')) text = text.substring(2);
    if (text.endsWith('.')) text = text.substring(0, text.length - 1);
    final labels = <String>[];
    for (final label in text.split('.')) {
      final ascii = label.runes.every((rune) => rune < 0x80)
          ? label
          : _punycodeEncode(label);
      if (ascii == null) {
        error?.call(invalidError);
        return null;
      }
      labels.add(ascii);
    }
    final name = labels.join('.');
    if (!_isCanonical(name)) {
      error?.call(invalidError);
      return null;
    }
    final domain = SplitTunnelDomain._(name);
    if (_reserved.any(
      (reserved) => SplitTunnelDomain._(reserved).covers(domain),
    )) {
      error?.call(reservedError);
      return null;
    }
    return domain;
  }

  static bool _isCanonical(String name) {
    if (name.isEmpty || name.length > 253) return false;
    final labels = name.split('.');
    if (labels.length < 2) return false;
    final label = RegExp(r'^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$');
    if (!labels.every(label.hasMatch)) return false;
    // A numeric top-level label would make an IPv4 literal look like a name.
    return !RegExp(r'^\d+$').hasMatch(labels.last);
  }

  /// This domain is [other] or one of its parents.
  bool covers(SplitTunnelDomain other) =>
      other.name == name || other.name.endsWith('.$name');

  /// Unicode form, for display only.
  String get displayName => [
    for (final label in name.split('.'))
      if (label.startsWith('xn--'))
        _punycodeDecode(label.substring(4)) ?? label
      else
        label,
  ].join('.');

  @override
  String toString() => name;

  @override
  bool operator ==(Object other) =>
      other is SplitTunnelDomain && other.name == name;

  @override
  int get hashCode => name.hashCode;
}

// Punycode (RFC 3492) for internationalized labels. Dart offers no Unicode
// normalization, so a label is encoded as typed, lowercased.
const _base = 36;
const _tMin = 1;
const _tMax = 26;
const _skew = 38;
const _damp = 700;
const _initialBias = 72;
const _initialN = 128;
const _maximumCodePoint = 0x10ffff;

int _adapt(int delta, int points, bool first) {
  var value = first ? delta ~/ _damp : delta ~/ 2;
  value += value ~/ points;
  var k = 0;
  while (value > ((_base - _tMin) * _tMax) ~/ 2) {
    value ~/= _base - _tMin;
    k += _base;
  }
  return k + (_base - _tMin + 1) * value ~/ (value + _skew);
}

int _threshold(int k, int bias) => k <= bias
    ? _tMin
    : k >= bias + _tMax
    ? _tMax
    : k - bias;

String? _punycodeEncode(String label) {
  final points = label.runes.toList();
  if (points.isEmpty || points.length > 63) return null;
  final output = StringBuffer();
  for (final point in points) {
    if (point < 0x80) output.writeCharCode(point);
  }
  final basic = output.length;
  if (basic > 0) output.write('-');
  var handled = basic;
  var n = _initialN;
  var delta = 0;
  var bias = _initialBias;
  while (handled < points.length) {
    var next = _maximumCodePoint + 1;
    for (final point in points) {
      if (point >= n && point < next) next = point;
    }
    delta += (next - n) * (handled + 1);
    n = next;
    for (final point in points) {
      if (point < n) delta++;
      if (point != n) continue;
      var q = delta;
      for (var k = _base; ; k += _base) {
        final t = _threshold(k, bias);
        if (q < t) break;
        final digit = t + (q - t) % (_base - t);
        output.writeCharCode(digit < 26 ? 0x61 + digit : 0x16 + digit);
        q = (q - t) ~/ (_base - t);
      }
      output.writeCharCode(q < 26 ? 0x61 + q : 0x16 + q);
      bias = _adapt(delta, handled + 1, handled == basic);
      delta = 0;
      handled++;
    }
    delta++;
    n++;
  }
  return 'xn--$output';
}

String? _punycodeDecode(String input) {
  final output = <int>[];
  final delimiter = input.lastIndexOf('-');
  var position = 0;
  if (delimiter > 0) {
    for (final unit in input.substring(0, delimiter).codeUnits) {
      if (unit >= 0x80) return null;
      output.add(unit);
    }
    position = delimiter + 1;
  }
  var n = _initialN;
  var i = 0;
  var bias = _initialBias;
  while (position < input.length) {
    final previous = i;
    var weight = 1;
    for (var k = _base; ; k += _base) {
      if (position >= input.length) return null;
      final unit = input.codeUnitAt(position++);
      final digit = unit >= 0x30 && unit <= 0x39
          ? unit - 0x16
          : unit >= 0x61 && unit <= 0x7a
          ? unit - 0x61
          : -1;
      if (digit < 0) return null;
      i += digit * weight;
      final t = _threshold(k, bias);
      if (digit < t) break;
      weight *= _base - t;
      if (i > 0x7fffffff || weight > 0x7fffffff) return null;
    }
    bias = _adapt(i - previous, output.length + 1, previous == 0);
    n += i ~/ (output.length + 1);
    if (n > _maximumCodePoint) return null;
    i %= output.length + 1;
    output.insert(i, n);
    i++;
  }
  return String.fromCharCodes(output);
}

/// User split-tunnel preferences. Disabled by default: nothing leaves the
/// tunnel until the user explicitly chooses it.
class SplitTunnelSettings {
  const SplitTunnelSettings({
    required this.enabled,
    required this.mode,
    required this.excludedRanges,
    required this.includedRanges,
    required this.allowLocalNetwork,
    this.excludedDomains = const [],
    this.includedDomains = const [],
  });

  static const disabled = SplitTunnelSettings(
    enabled: false,
    mode: SplitTunnelMode.exclude,
    excludedRanges: [],
    includedRanges: [],
    allowLocalNetwork: false,
  );

  final bool enabled;
  final SplitTunnelMode mode;
  final List<SplitTunnelRange> excludedRanges;
  final List<SplitTunnelRange> includedRanges;
  final bool allowLocalNetwork;

  /// Resolved by the VPN service while connected; each covers its subdomains.
  final List<SplitTunnelDomain> excludedDomains;
  final List<SplitTunnelDomain> includedDomains;

  List<SplitTunnelRange> get ranges =>
      mode == SplitTunnelMode.exclude ? excludedRanges : includedRanges;

  List<SplitTunnelDomain> get domains =>
      mode == SplitTunnelMode.exclude ? excludedDomains : includedDomains;

  /// The mode the native engines actually apply. An inclusion list that is
  /// empty, or an exclusion with nothing excluded, changes no traffic.
  String get effectiveMode {
    if (!enabled) return 'off';
    return switch (mode) {
      SplitTunnelMode.exclude =>
        excludedRanges.isNotEmpty ||
                excludedDomains.isNotEmpty ||
                allowLocalNetwork
            ? 'exclude'
            : 'off',
      SplitTunnelMode.include =>
        includedRanges.isNotEmpty || includedDomains.isNotEmpty
            ? 'include'
            : 'off',
    };
  }

  bool get isActive => effectiveMode != 'off';

  /// Arguments shared by both engines' prepare and connect calls. They must
  /// be identical for both calls: the native policy refuses to promote a
  /// prepared policy whose split settings differ. Empty when inactive, which
  /// the native boundary reads as "off". Domains are sent only when listed.
  Map<String, Object> get channelArguments {
    final active = effectiveMode;
    if (active == 'off') return const {};
    return {
      'splitTunnelMode': active,
      'splitTunnelRoutes': [for (final range in ranges) range.cidr],
      if (domains.isNotEmpty)
        'splitTunnelDomains': [for (final domain in domains) domain.name],
      'splitTunnelLan': active == 'exclude' && allowLocalNetwork,
    };
  }

  SplitTunnelSettings copyWith({
    bool? enabled,
    SplitTunnelMode? mode,
    List<SplitTunnelRange>? excludedRanges,
    List<SplitTunnelRange>? includedRanges,
    bool? allowLocalNetwork,
    List<SplitTunnelDomain>? excludedDomains,
    List<SplitTunnelDomain>? includedDomains,
  }) => SplitTunnelSettings(
    enabled: enabled ?? this.enabled,
    mode: mode ?? this.mode,
    excludedRanges: excludedRanges ?? this.excludedRanges,
    includedRanges: includedRanges ?? this.includedRanges,
    allowLocalNetwork: allowLocalNetwork ?? this.allowLocalNetwork,
    excludedDomains: excludedDomains ?? this.excludedDomains,
    includedDomains: includedDomains ?? this.includedDomains,
  );

  /// An address or range when the text looks like one, a domain otherwise.
  /// Returns the updated settings, or null with [error] set.
  SplitTunnelSettings? withAddedEntry(
    String input, {
    required void Function(String) error,
  }) {
    final text = input.trim();
    final address =
        RegExp(r'^[0-9./]+$').hasMatch(text) ||
        (text.contains(':') &&
            !text.contains('://') &&
            RegExp(r'^[0-9A-Fa-f:./%]+$').hasMatch(text));
    if (address) {
      return withAddedRange(
        text,
        error: (value) => error(
          value == SplitTunnelRange.invalidError
              ? SplitTunnelDomain.invalidError
              : value,
        ),
      );
    }
    return withAddedDomain(text, error: error);
  }

  /// Returns the updated list for the current mode, or null with [error] set.
  SplitTunnelSettings? withAddedDomain(
    String input, {
    required void Function(String) error,
  }) {
    final domain = SplitTunnelDomain.tryParse(input, error: error);
    if (domain == null) return null;
    if (domains.any((known) => known.covers(domain))) {
      error(SplitTunnelDomain.duplicateError);
      return null;
    }
    // A parent replaces the subdomains it now covers.
    final kept = [
      for (final known in domains)
        if (!domain.covers(known)) known,
    ];
    if (kept.length >= SplitTunnelDomain.maximumCount) {
      error(SplitTunnelDomain.limitError);
      return null;
    }
    final next = List<SplitTunnelDomain>.unmodifiable([...kept, domain]);
    return mode == SplitTunnelMode.exclude
        ? copyWith(excludedDomains: next)
        : copyWith(includedDomains: next);
  }

  SplitTunnelSettings withoutDomain(SplitTunnelDomain domain) {
    final next = List<SplitTunnelDomain>.unmodifiable(
      domains.where((item) => item != domain),
    );
    return mode == SplitTunnelMode.exclude
        ? copyWith(excludedDomains: next)
        : copyWith(includedDomains: next);
  }

  /// Returns the updated list for the current mode, or null with [error] set.
  SplitTunnelSettings? withAddedRange(
    String input, {
    required void Function(String) error,
  }) {
    final range = SplitTunnelRange.tryParse(input, error: error);
    if (range == null) return null;
    if (ranges.contains(range)) {
      error(SplitTunnelRange.duplicateError);
      return null;
    }
    if (ranges.length >= SplitTunnelRange.maximumCount) {
      error(SplitTunnelRange.limitError);
      return null;
    }
    final next = [...ranges, range];
    return mode == SplitTunnelMode.exclude
        ? copyWith(excludedRanges: List.unmodifiable(next))
        : copyWith(includedRanges: List.unmodifiable(next));
  }

  SplitTunnelSettings withoutRange(SplitTunnelRange range) {
    final next = List<SplitTunnelRange>.unmodifiable(
      ranges.where((item) => item != range),
    );
    return mode == SplitTunnelMode.exclude
        ? copyWith(excludedRanges: next)
        : copyWith(includedRanges: next);
  }

  /// Version 1 until a domain is listed, so an earlier build still reads
  /// a record without domains.
  String toStorageValue() {
    final withDomains =
        excludedDomains.isNotEmpty || includedDomains.isNotEmpty;
    return jsonEncode({
      'v': withDomains ? 2 : 1,
      'enabled': enabled,
      'mode': mode.name,
      'exclude': [for (final range in excludedRanges) range.cidr],
      'include': [for (final range in includedRanges) range.cidr],
      'lan': allowLocalNetwork,
      if (withDomains) ...{
        'excludeDomains': [for (final domain in excludedDomains) domain.name],
        'includeDomains': [for (final domain in includedDomains) domain.name],
      },
    });
  }

  /// Null for an unreadable record. Invalid entries are dropped rather than
  /// trusted: the native boundary would reject the whole request otherwise.
  static SplitTunnelSettings? tryParse(String value) {
    final Object? decoded;
    try {
      decoded = jsonDecode(value);
    } on FormatException {
      return null;
    }
    if (decoded is! Map) return null;
    final version = decoded['v'];
    if (version != 1 && version != 2) return null;
    final enabled = decoded['enabled'];
    final lan = decoded['lan'];
    final mode = switch (decoded['mode']) {
      'exclude' => SplitTunnelMode.exclude,
      'include' => SplitTunnelMode.include,
      _ => null,
    };
    if (enabled is! bool || lan is! bool || mode == null) return null;
    List<SplitTunnelRange>? ranges(Object? items) {
      if (items is! List) return null;
      final result = <SplitTunnelRange>[];
      for (final item in items) {
        if (item is! String) continue;
        final range = SplitTunnelRange.tryParse(item);
        if (range != null &&
            !result.contains(range) &&
            result.length < SplitTunnelRange.maximumCount) {
          result.add(range);
        }
      }
      return List.unmodifiable(result);
    }

    List<SplitTunnelDomain>? domains(Object? items) {
      if (items is! List) return null;
      final result = <SplitTunnelDomain>[];
      for (final item in items) {
        if (item is! String) continue;
        final domain = SplitTunnelDomain.tryParse(item);
        if (domain != null &&
            domain.name == item &&
            !result.any((known) => known.covers(domain)) &&
            result.length < SplitTunnelDomain.maximumCount) {
          result
            ..removeWhere(domain.covers)
            ..add(domain);
        }
      }
      return List.unmodifiable(result);
    }

    final excluded = ranges(decoded['exclude']);
    final included = ranges(decoded['include']);
    if (excluded == null || included == null) return null;
    final excludedNames = version == 2
        ? domains(decoded['excludeDomains'])
        : const <SplitTunnelDomain>[];
    final includedNames = version == 2
        ? domains(decoded['includeDomains'])
        : const <SplitTunnelDomain>[];
    if (excludedNames == null || includedNames == null) return null;
    return SplitTunnelSettings(
      enabled: enabled,
      mode: mode,
      excludedRanges: excluded,
      includedRanges: included,
      allowLocalNetwork: lan,
      excludedDomains: excludedNames,
      includedDomains: includedNames,
    );
  }
}

/// Stable code a native engine reports in its connect reply when included
/// ranges of an address family the tunnel does not carry get no route (M9).
const splitTunnelRangesUnroutedCode = 'split_tunnel_ranges_unrouted';

/// The unrouted ranges of a native connect reply, or an empty list. The
/// native side keeps them blocked outside the tunnel: this is a notice, not
/// a failure.
List<String> unroutedSplitTunnelRangesFromReply(Object? reply) {
  if (reply is! Map || reply['code'] != splitTunnelRangesUnroutedCode) {
    return const [];
  }
  final ranges = reply['splitTunnelUnroutedRanges'];
  if (ranges is! List) return const [];
  return List.unmodifiable(
    ranges.whereType<String>().where((range) => range.length <= 64).take(256),
  );
}
