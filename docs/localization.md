# Localization

The Flutter interface contains 70 translation catalogs, including simplified
and traditional Chinese. Catalogs are stored in `lib/l10n/catalogs/` and are
shared with the Windows client. `source.json` defines the message keys and the
source wording; each locale contains the same keys and preserves their
placeholders.

Edit the JSON catalogs, then regenerate the Dart constants and Swift startup
messages with the same command.

```sh
dart run tool/l10n/generate_catalogs.dart
dart run tool/l10n/generate_catalogs.dart --check
flutter test --no-pub test/catalog_integrity_test.dart test/localization_test.dart test/interface_texts_test.dart
```

The `--check` command is read-only and fails if a catalog is incomplete, has an
unknown key, an empty translation, invalid Unicode, different placeholders, or
if either generated file is stale. Do not hand-edit
`lib/l10n/generated_catalogs.dart` or
`macos/Runner/Platform/StartupFailureCatalog.swift`. The Flutter job of the CI runs the check
([when it runs](ci-costs.md#when-each-job-runs)).

A text that no catalog holds is shown in French in every language, without an
error. `test/interface_texts_test.dart` therefore looks for every text that
`lib/` holds in `source.json`, also when it reaches the window through a message
field, a list or a constant. Its short list of exceptions is for what the window
never shows.

The constants are compiled into each architecture of the application: about
6 MB each, or 12 MB installed and 6 MB in the DMG (measured on Windows, x64).
All the languages are kept in memory on purpose: the search of a location knows
the name of a country in every language, and the menu bar and the notifications
need their texts without waiting for a file.

With **System** as the language, the interface and the startup failure dialog
use the first preferred language of the user that has a catalog, and French when
none has.

Preserve tokens such as `{version}` exactly. Use wording appropriate to the
actual action and state. A text that speaks of a setting or of a button uses its
name on the screen, in every language: the kill switch, split tunneling,
**Connect** for the VPN and **Sign in** for the account
(`test/catalog_terms_test.dart`). Check long translations at narrow window sizes
and large text scales, and check right-to-left layout when relevant.

## macOS wording

The catalogs keep the Windows texts verbatim, so that both clients share them.
On macOS, `PlatformFeatures.adaptWording` adapts a text when it is rendered:

- "Windows" becomes "macOS" in every catalog, and the case ending that
  Estonian and Finnish attach to it follows a separator ("macOS-i",
  "macOS:n");
- when the French source key speaks of "ce PC", the "PC" that most catalogs
  keep becomes "Mac", also in the letters of their language ("pc", "ПК",
  "พีซี") and with inflections such as the German "PCs"; catalogs that
  translated it as "computer" stay as they are.

Texts that exist only on macOS (network extension approval, the Applications
folder, menu bar icon, releases page, local-only diagnostic reports, network
extension removal, local network out of reach) are ordinary catalog keys,
translated in every catalog.
Their wording follows the names of the macOS interface in each language, for
example **System Settings → General → Login Items & Extensions**.

The network extension and the Swift code return stable error codes, which the
Dart layer maps to catalog messages. The native texts are:

- the startup failure dialog, shown before Flutter runs (for example when
  another instance cannot be activated):
  `macos/Runner/Platform/StartupFailureCatalog.swift` holds its texts for every
  catalog. The generator takes the `startup_failure` and `close` messages
  from the same JSON catalogs as the rest of the interface.
- the menu bar of the application at the top of the screen (application, Edit,
  View, Window and Help menus): `macos/Runner/Base.lproj/MainMenu.xib` holds
  it in English, and Dart renames its items from the catalogs as soon as the
  interface is ready, then at each change of language (`setMenuTitles`). What
  macOS names itself (the full screen item, the items that it adds to these
  menus) follows the language of macOS. The menu of the FuzeVPN icon is built
  by Dart;
- the system extension approval text (`NSSystemExtensionUsageDescription`), in
  English only.

`CFBundleLocalizations` (`macos/Runner/Info.plist`) lists the languages of the
catalogs, so that macOS uses them for its own texts in the application, lays the
window out from right to left where the language asks for it, and lets the user
choose a language for FuzeVPN alone in **System Settings → General → Language &
Region**. A new catalog is added to it; `test/application_menu_test.dart`
checks the list.

Punjabi uses Gurmukhi, Azerbaijani and Uzbek use Latin, and Serbian uses
Cyrillic. Hebrew and Pashto use right-to-left layout alongside Arabic, Persian
and Urdu.

Translation contributions follow the licensing and review rules in
[CONTRIBUTING.md](../CONTRIBUTING.md).
