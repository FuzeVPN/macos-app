// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/cupertino.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';

import 'app_localizations.dart';
import 'framework_editing_labels.dart';

/// Keep the application's locale even where Flutter has no framework catalog.
/// Supported Flutter translations remain authoritative for standard controls.
const appFrameworkLocalizationsDelegates = <LocalizationsDelegate<dynamic>>[
  _MaterialDelegate(),
  _WidgetsDelegate(),
  _CupertinoDelegate(),
];

class _MaterialDelegate extends LocalizationsDelegate<MaterialLocalizations> {
  const _MaterialDelegate();
  @override
  bool isSupported(Locale locale) =>
      AppLocalizations.delegate.isSupported(locale);
  @override
  Future<MaterialLocalizations> load(Locale locale) =>
      GlobalMaterialLocalizations.delegate.isSupported(locale)
      ? GlobalMaterialLocalizations.delegate.load(locale)
      : SynchronousFuture(_AppMaterialLocalizations(locale));
  @override
  bool shouldReload(_MaterialDelegate old) => false;
}

class _AppMaterialLocalizations extends DefaultMaterialLocalizations {
  _AppMaterialLocalizations(Locale locale)
    : strings = AppStrings.forLanguage(AppLanguageLocale.fromLocale(locale)),
      controls = _controls[locale.languageCode]!,
      editing = frameworkEditingLabels[locale.languageCode]!;
  final AppStrings strings;
  final _ControlLabels controls;
  final List<String> editing;
  @override
  String get openAppDrawerTooltip => controls.openDrawer;
  @override
  String get drawerLabel => controls.drawer;
  @override
  String get popupMenuLabel => controls.popup;
  @override
  String get showMenuTooltip => controls.showMenu;
  @override
  String get menuDismissLabel => controls.dismissMenu;
  @override
  String get backButtonTooltip => controls.back;
  @override
  String get dialogLabel => controls.dialog;
  @override
  String get alertDialogLabel => controls.alert;

  // Flutter reads expandedHint while the tile is collapsed, and vice versa.
  @override
  String get expandedHint => controls.collapsedState;
  @override
  String get collapsedHint => controls.expandedState;
  @override
  String get expansionTileCollapsedHint => controls.doubleTapToShow;
  @override
  String get expansionTileExpandedHint => controls.doubleTapToHide;
  @override
  String get expansionTileCollapsedTapHint => controls.showDetails;
  @override
  String get expansionTileExpandedTapHint => controls.hideDetails;

  @override
  String get deleteButtonTooltip => strings.text('Supprimer');
  @override
  String get cutButtonLabel => editing[0];
  @override
  String get copyButtonLabel => editing[1];
  @override
  String get pasteButtonLabel => editing[2];
  @override
  String get selectAllButtonLabel => editing[3];
  @override
  String get clearButtonTooltip => editing[4];
  @override
  String get searchFieldLabel => editing[5];
  @override
  String get lookUpButtonLabel => editing[6];
  @override
  String get shareButtonLabel => editing[7];
  @override
  String get continueButtonLabel => strings.text('Continuer');
  @override
  String get cancelButtonLabel => strings.text('Annuler');
  @override
  String get closeButtonLabel => strings.text('Fermer');
  @override
  String get closeButtonTooltip => closeButtonLabel;
  @override
  String get modalBarrierDismissLabel => closeButtonLabel;
}

// Desktop controls for languages without a Material catalog.
// Pashto needs the Cupertino editing labels only.
typedef _ControlLabels = ({
  String openDrawer,
  String drawer,
  String popup,
  String showMenu,
  String dismissMenu,
  String back,
  String dialog,
  String alert,
  String collapsedState,
  String expandedState,
  String showDetails,
  String hideDetails,
  String doubleTapToShow,
  String doubleTapToHide,
});

const _controls = <String, _ControlLabels>{
  'ha': (
    openDrawer: 'Buɗe menu na kewayawa',
    drawer: 'Menu na kewayawa',
    popup: 'Menu mai tasowa',
    showMenu: 'Nuna menu',
    dismissMenu: 'Rufe menu',
    back: 'Koma baya',
    dialog: 'Tagar tattaunawa',
    alert: 'Faɗakarwa',
    collapsedState: 'An rufe',
    expandedState: 'An buɗe',
    showDetails: 'Nuna cikakkun bayanai',
    hideDetails: 'Ɓoye cikakkun bayanai',
    doubleTapToShow: 'Danna sau biyu don nuna cikakkun bayanai',
    doubleTapToHide: 'Danna sau biyu don ɓoye cikakkun bayanai',
  ),
  'mg': (
    openDrawer: 'Sokafy ny menio fitetezana',
    drawer: 'Menio fitetezana',
    popup: 'Menio mipoitra',
    showMenu: 'Asehoy ny menio',
    dismissMenu: 'Akatony ny menio',
    back: 'Miverina',
    dialog: 'Varavarankelin-dresaka',
    alert: 'Fanairana',
    collapsedState: 'Mihidy',
    expandedState: 'Misokatra',
    showDetails: 'Asehoy ny antsipiriany',
    hideDetails: 'Afeno ny antsipiriany',
    doubleTapToShow: 'Tsindrio indroa mba hampisehoana ny antsipiriany',
    doubleTapToHide: 'Tsindrio indroa mba hanafenana ny antsipiriany',
  ),
  'so': (
    openDrawer: 'Fur liiska hagidda',
    drawer: 'Liiska hagidda',
    popup: 'Liiska soo baxa',
    showMenu: 'Muuji liiska',
    dismissMenu: 'Xir liiska',
    back: 'Dib u noqo',
    dialog: 'Daaqadda wada hadalka',
    alert: 'Digniin',
    collapsedState: 'Waa xiran yahay',
    expandedState: 'Waa furan yahay',
    showDetails: 'Muuji faahfaahinta',
    hideDetails: 'Qari faahfaahinta',
    doubleTapToShow: 'Laba jeer taabo si aad u muujiso faahfaahinta',
    doubleTapToHide: 'Laba jeer taabo si aad u qariso faahfaahinta',
  ),
  'yo': (
    openDrawer: 'Ṣí àkójọ ìtọ́sọ́nà',
    drawer: 'Àkójọ ìtọ́sọ́nà',
    popup: 'Àkójọ tó yọ jáde',
    showMenu: 'Fi àkójọ hàn',
    dismissMenu: 'Tì àkójọ náà',
    back: 'Padà',
    dialog: 'Fèrèsé ìjíròrò',
    alert: 'Ìkìlọ̀',
    collapsedState: 'Ó ti tì',
    expandedState: 'Ó ti ṣí',
    showDetails: 'Fi àwọn àlàyé hàn',
    hideDetails: 'Fi àwọn àlàyé pamọ́',
    doubleTapToShow: 'Tẹ̀ ẹ́ lẹ́ẹ̀mejì láti fi àwọn àlàyé hàn',
    doubleTapToHide: 'Tẹ̀ ẹ́ lẹ́ẹ̀mejì láti fi àwọn àlàyé pamọ́',
  ),
  'ig': (
    openDrawer: 'Mepee menu njikwa',
    drawer: 'Menu njikwa',
    popup: 'Menu na-apụta',
    showMenu: 'Gosi menu',
    dismissMenu: 'Mechie menu',
    back: 'Laghachi',
    dialog: 'Igbe mkparịta ụka',
    alert: 'Ịdọ aka ná ntị',
    collapsedState: 'E mechiri ya',
    expandedState: 'E meghere ya',
    showDetails: 'Gosi nkọwa',
    hideDetails: 'Zoo nkọwa',
    doubleTapToShow: 'Pịa ugboro abụọ iji gosi nkọwa',
    doubleTapToHide: 'Pịa ugboro abụọ iji zoo nkọwa',
  ),
  'rw': (
    openDrawer: 'Fungura menu yo kugendamo',
    drawer: 'Menu yo kugendamo',
    popup: 'Menu yigaragaza',
    showMenu: 'Erekana menu',
    dismissMenu: 'Funga menu',
    back: 'Subira inyuma',
    dialog: 'Idirishya ry’ikiganiro',
    alert: 'Iburira',
    collapsedState: 'Birafunze',
    expandedState: 'Birafunguye',
    showDetails: 'Erekana ibisobanuro',
    hideDetails: 'Hisha ibisobanuro',
    doubleTapToShow: 'Kanda inshuro ebyiri kugira ngo werekane ibisobanuro',
    doubleTapToHide: 'Kanda inshuro ebyiri kugira ngo uhishe ibisobanuro',
  ),
};

class _WidgetsDelegate extends LocalizationsDelegate<WidgetsLocalizations> {
  const _WidgetsDelegate();
  @override
  bool isSupported(Locale locale) =>
      AppLocalizations.delegate.isSupported(locale);
  @override
  Future<WidgetsLocalizations> load(Locale locale) =>
      GlobalWidgetsLocalizations.delegate.isSupported(locale)
      ? GlobalWidgetsLocalizations.delegate.load(locale)
      : SynchronousFuture(const DefaultWidgetsLocalizations());
  @override
  bool shouldReload(_WidgetsDelegate old) => false;
}

class _CupertinoDelegate extends LocalizationsDelegate<CupertinoLocalizations> {
  const _CupertinoDelegate();
  @override
  bool isSupported(Locale locale) =>
      AppLocalizations.delegate.isSupported(locale);
  @override
  Future<CupertinoLocalizations> load(Locale locale) =>
      GlobalCupertinoLocalizations.delegate.isSupported(locale)
      ? GlobalCupertinoLocalizations.delegate.load(locale)
      : SynchronousFuture(_AppCupertinoLocalizations(locale));
  @override
  bool shouldReload(_CupertinoDelegate old) => false;
}

class _AppCupertinoLocalizations extends DefaultCupertinoLocalizations {
  _AppCupertinoLocalizations(Locale locale)
    : strings = AppStrings.forLanguage(AppLanguageLocale.fromLocale(locale)),
      editing = frameworkEditingLabels[locale.languageCode]!;
  final AppStrings strings;
  final List<String> editing;
  @override
  String get cutButtonLabel => editing[0];
  @override
  String get copyButtonLabel => editing[1];
  @override
  String get pasteButtonLabel => editing[2];
  @override
  String get selectAllButtonLabel => editing[3];
  @override
  String get clearButtonLabel => editing[4];
  @override
  String get searchTextFieldPlaceholderLabel => editing[5];
  @override
  String get lookUpButtonLabel => editing[6];
  @override
  String get shareButtonLabel => editing[7];
  @override
  String get cancelButtonLabel => strings.text('Annuler');
  @override
  String get modalBarrierDismissLabel => strings.text('Fermer');
}
