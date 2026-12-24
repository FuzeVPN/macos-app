// SPDX-License-Identifier: MPL-2.0

const _baseLetters = {
  'a': 'áàâäãåāăąảạấầẩẫậắằẳẵặ',
  'ae': 'æ',
  'b': 'ɓ',
  'c': 'çćč',
  'd': 'ďđɗ',
  'e': 'éèêëēĕėęěẻẽẹếềểễệə',
  'g': 'ğģ',
  'i': 'íìîïīĭįıĩỉị',
  'k': 'ķƙ',
  'l': 'łľĺļ',
  'n': 'ñńňņǹṅ',
  'o': 'óòôöõøōŏőỏọốồổỗộơớờởỡợ',
  'oe': 'œ',
  'r': 'řŕŗ',
  's': 'śšşșṣ',
  'ss': 'ß',
  't': 'ťţț',
  'u': 'úùûüūŭůűųũủụưứừửữự',
  'y': 'ýÿỳỷỹỵ',
  'z': 'źżž',
  'α': 'ά',
  'ε': 'έ',
  'η': 'ή',
  'ι': 'ίϊΐ',
  'ο': 'ό',
  'υ': 'ύϋΰ',
  'ω': 'ώ',
  'σ': 'ς',
  'е': 'ё',
  "'": '’‘ʼʻ',
};

final _baseLetterOf = {
  for (final MapEntry(key: base, value: letters) in _baseLetters.entries)
    for (final rune in letters.runes) rune: base,
};

/// Letters that close the alphabet of their language: they are read after Z,
/// not as an accented A, O or U.
const _lettersAfterZ = {
  'da': 'æøå',
  'et': 'õäöü',
  'fi': 'åäö',
  'nb': 'æøå',
  'sv': 'åäö',
};

/// Combining marks (the dot that "İ" leaves in lower case included) and the
/// invisible joiners.
bool _isMark(int rune) =>
    (rune >= 0x300 && rune <= 0x36f) || (rune >= 0x200b && rune <= 0x200d);

String _fold(String text, {String lettersAfterZ = ''}) {
  final lower = text.toLowerCase();
  if (!lower.codeUnits.any((unit) => unit > 0x7f)) return lower;
  final folded = StringBuffer();
  for (final rune in lower.runes) {
    if (_isMark(rune)) continue;
    final letter = String.fromCharCode(rune);
    final afterZ = lettersAfterZ.indexOf(letter);
    folded.write(afterZ < 0 ? _baseLetterOf[rune] ?? letter : '{$afterZ');
  }
  return folded.toString();
}

/// [text] in lower case and without its accents, to compare what a user
/// types with a name whatever the keyboard. Scripts without accents are kept.
String foldForSearch(String text) => _fold(text);

/// Orders names for a list shown in the language [catalogCode]: an accent
/// does not send a name after Z, except where its letter really comes last.
int compareLocalizedNames(String a, String b, String catalogCode) {
  final last = _lettersAfterZ[catalogCode] ?? '';
  final order = _fold(a, lettersAfterZ: last)
      .compareTo(_fold(b, lettersAfterZ: last));
  return order != 0 ? order : a.compareTo(b);
}
