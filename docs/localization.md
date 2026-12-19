# Localization

The Flutter interface contains 70 translation catalogs, including simplified
and traditional Chinese. Catalogs are stored in `lib/l10n/catalogs/` and are
shared with the Windows client. `source.json` defines the message keys and the
source wording; each locale contains the same keys and preserves their
placeholders.

Edit the JSON catalogs, then regenerate the committed Dart constants:

```sh
dart run tool/l10n/generate_catalogs.dart
dart run tool/l10n/generate_catalogs.dart --check
flutter test --no-pub test/catalog_integrity_test.dart test/localization_test.dart
```

The `--check` command is read-only and fails if a catalog is incomplete, has an
unknown key, an empty translation, invalid Unicode, different placeholders, or
if the committed generated file is stale. Do not hand-edit
`lib/l10n/generated_catalogs.dart`. The Flutter job of the CI runs the check
([when it runs](ci-costs.md#when-each-job-runs)).

Preserve tokens such as `{version}` exactly. Use wording appropriate to the
actual action and state. Check long translations at narrow window sizes and
large text scales, and check right-to-left layout when relevant.

## macOS wording

The catalogs keep the Windows texts verbatim, so that both clients share them.
On macOS, `PlatformFeatures.adaptWording` adapts a text when it is rendered:

- "Windows" becomes "macOS" in every catalog;
- when the French source key speaks of "ce PC", the Latin "PC" that most
  catalogs keep becomes "Mac" (inflections such as the German "PCs"
  included); catalogs that translated it as "computer" stay as they are.

Texts that exist only on macOS (network extension approval, the Applications
folder, menu bar icon, releases page, local-only diagnostic reports, network
extension removal) are ordinary catalog keys, translated in every catalog.
Their wording follows the names of the macOS interface in each language, for
example **System Settings → General → Login Items & Extensions**.

The network extension and the Swift code return stable error codes, which the
Dart layer maps to catalog messages. The only native texts are those of the
startup failure dialog, shown before Flutter runs (for example when another
instance cannot be activated): `macos/Runner/Platform/StartupFailureCatalog.swift`
holds them for every catalog, derived from the same JSON catalogs (the
`startup_failure` and `close` texts of the Windows native catalog). Keep it in
sync when those texts change. The system extension approval text
(`NSSystemExtensionUsageDescription`) is in English.

Punjabi uses Gurmukhi, Azerbaijani and Uzbek use Latin, and Serbian uses
Cyrillic. Hebrew and Pashto use right-to-left layout alongside Arabic, Persian
and Urdu.

Translation contributions follow the licensing and review rules in
[CONTRIBUTING.md](../CONTRIBUTING.md).
