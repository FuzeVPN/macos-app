// SPDX-License-Identifier: MPL-2.0
/// One string literal of a Dart source, adjacent literals joined.
class DartLiteral {
  DartLiteral(this.line, this.call);

  /// Line of its first quote.
  final int line;

  /// The function whose arguments hold it, however deep in a switch, a list or
  /// a condition: `tr` for `tr(busy ? 'a' : 'b')`. Empty outside any call.
  final String call;

  /// Whether it is only compared: the pattern of a switch arm, an operand.
  bool isCompared = false;

  final _text = StringBuffer();

  /// Its value, with [interpolation] in place of each `$name` and `${...}`.
  String get text => _text.toString();

  static const interpolation = '\u0000';
}

/// Every string literal of [source], those inside interpolations included.
/// Comments, `import`, `export` and `part` lines hold none.
List<DartLiteral> dartLiterals(String source) => _Lexer(source).read();

class _Lexer {
  _Lexer(this.source);

  final String source;
  final _literals = <DartLiteral>[];
  int _at = 0;

  static final _directive = RegExp(
    r'''^\s*(?:import|export|part(?: of)?|library)\b[^;]*;''',
    multiLine: true,
  );
  static final _blank = RegExp(r'\s+');
  static final _word = RegExp(r'[A-Za-z_$][\w$]*');
  static final _name = RegExp(r'[A-Za-z_]\w*');
  static final _quote = RegExp('r?(?:\'\'\'|"""|\'|")');
  static final _comparison = RegExp(r'=>|[=!]=|\|\|');

  /// Words that open a parenthesis without calling anything.
  static const _keywords = {'if', 'for', 'while', 'switch', 'catch', 'assert'};

  List<DartLiteral> read() {
    _code(end: null);
    return _literals..sort((a, b) => a.line.compareTo(b.line));
  }

  int get _line => '\n'.allMatches(source.substring(0, _at)).length + 1;

  /// Reads code up to the brace that closes an interpolation, or to the end.
  void _code({required String? end}) {
    // The function each open bracket belongs to.
    final calls = <String>[''];
    var word = '';
    var compared = false;
    DartLiteral? previous;
    while (_at < source.length) {
      if (_blank.matchAsPrefix(source, _at) case final blank?) {
        _at = blank.end;
        continue;
      }
      if (source.startsWith('//', _at)) {
        final next = source.indexOf('\n', _at);
        _at = next < 0 ? source.length : next;
        continue;
      }
      if (source.startsWith('/*', _at)) {
        _blockComment();
        continue;
      }
      if (_quote.matchAsPrefix(source, _at) case final quote?) {
        final literal = previous ?? DartLiteral(_line, calls.last);
        if (previous == null) _literals.add(literal);
        literal.isCompared |= compared;
        _string(quote[0]!, literal);
        previous = literal;
        word = '';
        continue;
      }
      final comparison = _comparison.matchAsPrefix(source, _at);
      if (comparison != null) previous?.isCompared = true;
      compared = comparison?[0]!.endsWith('=') ?? false;
      previous = null;
      if (comparison != null) {
        _at = comparison.end;
        word = '';
        continue;
      }
      if (_word.matchAsPrefix(source, _at) case final match?) {
        final directive =
            const {'import', 'export', 'part', 'library'}.contains(match[0])
            ? _directive.matchAsPrefix(source, _at)
            : null;
        _at = directive?.end ?? match.end;
        word = directive == null ? match[0]! : '';
        continue;
      }
      final char = source[_at++];
      switch (char) {
        case '(' when word.isNotEmpty && !_keywords.contains(word):
          calls.add(word);
        case '(' || '[' || '{':
          calls.add(calls.last);
        case ')' || ']' || '}':
          if (calls.length == 1) {
            if (char == end) return;
            throw FormatException('Unbalanced $char', source, _at - 1);
          }
          calls.removeLast();
      }
      word = '';
    }
    if (end != null || calls.length != 1) {
      throw FormatException('Unexpected end', source, _at);
    }
  }

  void _blockComment() {
    var depth = 0;
    do {
      if (source.startsWith('/*', _at)) {
        depth++;
        _at += 2;
      } else if (source.startsWith('*/', _at)) {
        depth--;
        _at += 2;
      } else {
        _at++;
      }
    } while (depth > 0);
  }

  void _string(String opening, DartLiteral literal) {
    final raw = opening.startsWith('r');
    final quote = raw ? opening.substring(1) : opening;
    final text = literal._text;
    _at += opening.length;
    while (!source.startsWith(quote, _at)) {
      final char = source[_at];
      if (char == '\n' && quote.length == 1) {
        throw FormatException('Unterminated string', source, _at);
      }
      if (!raw && char == r'\') {
        _escape(text);
      } else if (!raw && char == r'$') {
        _at++;
        text.write(DartLiteral.interpolation);
        if (source[_at] == '{') {
          _at++;
          _code(end: '}');
        } else {
          _at = _name.matchAsPrefix(source, _at)!.end;
        }
      } else {
        text.write(char);
        _at++;
      }
    }
    _at += quote.length;
  }

  static final _codeUnit = RegExp(
    r'\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|u\{([0-9A-Fa-f]+)\})',
  );

  void _escape(StringBuffer text) {
    if (_codeUnit.matchAsPrefix(source, _at) case final match?) {
      text.writeCharCode(
        int.parse(match[1] ?? match[2] ?? match[3]!, radix: 16),
      );
      _at = match.end;
      return;
    }
    final char = source[_at + 1];
    text.write(
      const {
            'n': '\n',
            't': '\t',
            'r': '\r',
            'b': '\b',
            'f': '\f',
            'v': '\v',
          }[char] ??
          char,
    );
    _at += 2;
  }
}
