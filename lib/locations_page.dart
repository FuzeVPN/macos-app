// SPDX-License-Identifier: MPL-2.0
part of 'app_shell.dart';

class _LocationsPage extends StatefulWidget {
  const _LocationsPage({
    super.key,
    required this.controller,
    required this.searchRequest,
    required this.onChooseProtocol,
  });

  final AppController controller;
  final Object? searchRequest;
  final VoidCallback onChooseProtocol;

  @override
  State<_LocationsPage> createState() => _LocationsPageState();
}

/// One list filter at a time; a server can still match several of them.
enum _LocationFilter { all, favorites, p2p }

class _ServerKey extends ValueKey<String> {
  const _ServerKey(super.value);
}

/// One snapshot for the current ordered catalogue and display language.
/// Search terms and city ordering are computed only when first used.
class _LocationDirectory {
  _LocationDirectory(List<Location> locations, this.strings, this.names)
    : ordered = List.unmodifiable(locations);

  final List<Location> ordered;
  final AppStrings strings;
  final LocationNames names;
  late final p2pCount = ordered.where((item) => item.p2pAllowed).length;
  late final countries = [...buildLocationDirectory(ordered)]
    ..sort(
      (a, b) => strings.compareNames(
        strings.countryName(a.countryCode),
        strings.countryName(b.countryCode),
      ),
    );
  final _cities = <String, List<CityLocationGroup>>{};

  List<CityLocationGroup> cities(CountryLocationGroup country) =>
      _cities[country.countryCode] ??= [...country.cities]
        ..sort((a, b) => strings.compareNames(a.city, b.city));

  late final _terms = [
    for (final item in ordered)
      (
        name: foldForSearch(names.name(item).title),
        city: foldForSearch(item.city),
      ),
  ];

  List<Location> filter(
    _LocationFilter filter,
    String query,
    bool Function(Location) isFavorite,
  ) {
    final countryMatches = <String, bool>{};
    bool matchesCountry(String code) =>
        countryMatches[code] ??= strings.countryMatches(code, query);

    final results = <Location>[];
    for (var index = 0; index < ordered.length; index++) {
      final item = ordered[index];
      if (filter == _LocationFilter.p2p && !item.p2pAllowed) continue;
      if (filter == _LocationFilter.favorites && !isFavorite(item)) continue;
      if (query.isEmpty ||
          _terms[index].name.contains(query) ||
          _terms[index].city.contains(query) ||
          matchesCountry(item.countryCode)) {
        results.add(item);
      }
    }
    return results;
  }
}

class _LocationsPageState extends State<_LocationsPage> {
  final _searchController = TextEditingController();
  final _searchFocus = FocusNode();
  Object? _handledSearchRequest;
  final _scrollController = ScrollController();
  Key? _listKey;
  String _query = '';
  _LocationFilter _filter = _LocationFilter.all;
  String? _countryCode;
  String? _city;
  _LocationDirectory? _directory;
  bool _catalogueDirty = true;

  List<Location> get _offeredLocations {
    final controller = widget.controller;
    if (controller.apiReachable) return controller.orderedLocations;
    // A previous catalogue may still be in memory. Only the selected
    // activation can be reused without contacting the service.
    final cached = controller.selectedLocation;
    return cached != null && controller.canResumeOffline ? [cached] : const [];
  }

  @override
  void didUpdateWidget(covariant _LocationsPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    _catalogueDirty = true;
  }

  _LocationDirectory _directoryFor(AppStrings strings) {
    final previous = _directory;
    // A cached Stealth grant may expire between controller notifications.
    final controller = widget.controller;
    final timeSensitive =
        !controller.apiReachable ||
        controller.protocolPreference == VpnProtocolPreference.stealth;
    final refresh = _catalogueDirty || previous == null || timeSensitive;
    final offered = refresh ? _offeredLocations : previous.ordered;
    final names = refresh ? controller.locationNames : previous.names;
    _catalogueDirty = false;
    if (previous != null &&
        previous.names == names &&
        previous.strings.language == strings.language &&
        listEquals(previous.ordered, offered)) {
      return previous;
    }
    return _directory = _LocationDirectory(offered, strings, names);
  }

  CountryLocationGroup? _currentCountry(_LocationDirectory directory) {
    if (_countryCode == null) return null;
    // A refreshed catalogue may remove the last available server in a city
    // or country. Return to the closest remaining level, never a stale row.
    final country = directory.countries
        .where((group) => group.countryCode == _countryCode)
        .firstOrNull;
    if (country == null) {
      _countryCode = null;
      _city = null;
    }
    return country;
  }

  @override
  void dispose() {
    _searchController.dispose();
    _searchFocus.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  String _cityKey(CityLocationGroup city) => city.city.toLowerCase();

  void _navigate({String? countryCode, String? city}) {
    setState(() {
      _countryCode = countryCode;
      _city = city;
    });
    _scrollToTop();
  }

  void _scrollToTop() {
    if (!_scrollController.hasClients) return;
    final position = _scrollController.position;
    if (position.pixels > position.viewportDimension) {
      // Start a fresh variable-height list on a distant jump (e.g. Ctrl+F).
      // Otherwise SliverList measures every intervening row on the way up.
      setState(() => _listKey = UniqueKey());
    }
    position.jumpTo(0);
  }

  void _focusSearchIfRequested() {
    final request = widget.searchRequest;
    if (request == null || request == _handledSearchRequest) return;
    _handledSearchRequest = request;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted ||
          widget.controller.section != AppSection.locations ||
          request != widget.searchRequest) {
        return;
      }
      _scrollToTop();
      _searchFocus.requestFocus();
      _searchController.selection = TextSelection(
        baseOffset: 0,
        extentOffset: _searchController.text.length,
      );
    });
  }

  Location? _candidate(List<Location> locations) =>
      widget.controller.preferredLocation(locations);

  String _unavailableReason(List<Location> locations) =>
      context.tr('Aucun serveur compatible avec le protocole choisi.');

  VoidCallback? _select(Location? location) =>
      location == null || widget.controller.isConnectionBusy
      ? null
      : () => _requestLocationChange(context, widget.controller, location);

  Widget _server(
    _LocationDirectory directory,
    Location location, {
    String? cityTitle,
    Key? key,
  }) {
    final controller = widget.controller;
    final candidate = _candidate([location]);
    return _LocationRow(
      key: key ?? ValueKey('location-server-${location.id}'),
      location: location,
      name: directory.names.name(location),
      title: cityTitle,
      unavailableReason: candidate == null
          ? _unavailableReason([location])
          : null,
      selected: location.id == controller.selectedLocation?.id,
      favorite: controller.isFavoriteLocation(location),
      recent: controller.isRecentLocation(location),
      onTap: _select(candidate),
      onToggleFavorite: () => controller.toggleFavoriteLocation(location),
    );
  }

  Widget _group(
    _LocationDirectory directory, {
    required String keySuffix,
    required String name,
    required String countryCode,
    required List<Location> locations,
    required String count,
    required String openLabel,
    required String openTooltip,
    required VoidCallback onOpen,
  }) {
    final candidate = _candidate(locations);
    final selected =
        candidate != null &&
        candidate.id == widget.controller.selectedLocation?.id;
    return _LocationGroupRow(
      selectionKey: ValueKey('location-select-$keySuffix'),
      expansionKey: ValueKey('location-open-$keySuffix'),
      countryCode: countryCode,
      name: name,
      count: count,
      candidateLabel: candidate == null
          ? _unavailableReason(locations)
          : context
                .tr(selected ? 'Sélectionné : {server}' : 'Choisir : {server}')
                .replaceAll(
                  '{server}',
                  directory.names.name(candidate).label(directory.strings),
                ),
      selected: selected,
      p2pAllowed: candidate?.p2pAllowed ?? false,
      onSelect: _select(candidate),
      selectionLabel: context
          .tr('Sélectionner {name}')
          .replaceAll('{name}', name),
      openLabel: context.tr(openLabel),
      openTooltip: openTooltip,
      onOpen: onOpen,
    );
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final strings = AppLocalizations.of(context).strings;
    final directory = _directoryFor(strings);
    final ordered = directory.ordered;
    final noCompatibleLocation = _NoticeCard(
      icon: Icons.tune_outlined,
      title: 'Protocole VPN',
      message:
          'Aucun emplacement compatible n’est disponible pour ce protocole.',
      actionLabel: 'Réglages',
      onAction: widget.onChooseProtocol,
    );
    final country = _currentCountry(directory);
    final city = _city == null
        ? null
        : country?.cities
              .where((group) => _cityKey(group) == _city)
              .firstOrNull;
    if (city == null) _city = null;
    final query = foldForSearch(_query.trim());
    final searching = query.isNotEmpty;
    final filtering = searching || _filter != _LocationFilter.all;
    final favoriteCount = ordered.where(controller.isFavoriteLocation).length;
    final p2pCount = directory.p2pCount;
    final matches = filtering
        ? directory.filter(_filter, query, controller.isFavoriteLocation)
        : const <Location>[];
    final visibleLocations = filtering
        ? matches
        : city?.locations ?? country?.locations ?? ordered;
    final showServers = filtering || city != null;
    final rowCount = showServers
        ? visibleLocations.length
        : country?.cities.length ?? directory.countries.length;

    // Let Flutter move the focused star with its server when a favorite
    // changes rank. Do not request focus again after an asynchronous save.
    late final serverIndices = {
      for (var i = 0; i < visibleLocations.length; i++)
        visibleLocations[i].id: i,
    };

    Widget rowAt(int index) {
      if (showServers) return _server(directory, visibleLocations[index]);
      if (country != null) {
        final group = directory.cities(country)[index];
        final keySuffix = 'city-${country.countryCode}-${_cityKey(group)}';
        if (group.locations.length == 1) {
          return _server(
            directory,
            group.locations.single,
            cityTitle: group.city,
            key: ValueKey('location-select-$keySuffix'),
          );
        }
        return _group(
          directory,
          keySuffix: keySuffix,
          name: group.city,
          countryCode: country.countryCode,
          locations: group.locations,
          count: strings.serverCount(group.locations.length),
          openLabel: 'Serveurs',
          openTooltip: context
              .tr('Serveurs à {name}')
              .replaceAll('{name}', group.city),
          onOpen: () => _navigate(
            countryCode: country.countryCode,
            city: _cityKey(group),
          ),
        );
      }
      final group = directory.countries[index];
      final name = _countryName(context, group.countryCode);
      return _group(
        directory,
        keySuffix: 'country-${group.countryCode}',
        name: name,
        countryCode: group.countryCode,
        locations: group.locations,
        count:
            '${strings.cityCount(group.cities.length)} · ${strings.serverCount(group.locations.length)}',
        openLabel: 'Villes',
        openTooltip: context.tr('Villes de {name}').replaceAll('{name}', name),
        onOpen: () => _navigate(countryCode: group.countryCode),
      );
    }

    // The title names what the list shows: the chosen filter (a search with
    // Tous covers every country) or the current level of the country > city >
    // server directory.
    final listTitle = _filter == _LocationFilter.favorites
        ? context.tr('Favoris')
        : _filter == _LocationFilter.p2p
        ? 'P2P'
        : searching
        ? context.tr('Tous les pays')
        : city != null
        ? context.tr('Serveurs à {name}').replaceAll('{name}', city.city)
        : country != null
        ? context.tr('Villes')
        : context.tr('Tous les pays');
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return _PageLayout(
      scrollController: _scrollController,
      title: 'Emplacements',
      notice: controller.locationRefusal != null
          ? _NoticeCard(
              icon: Icons.error_outline,
              title: 'Connexion impossible',
              message: controller.locationRefusal!,
            )
          : controller.locationMigrationError == null
          ? null
          : _NoticeCard(
              icon: Icons.info_outline,
              title: 'Changement de serveur',
              message: controller.locationMigrationError!,
            ),
      subtitle: controller.isLocationMigrationActive
          ? (controller.locationMigrationMessage ??
                'Changement de serveur en cours…')
          // No server can be chosen meanwhile.
          : controller.isConnectionCommandRunning || controller.isStoppingVpn
          ? 'Veuillez patienter pendant l’opération VPN en cours.'
          : controller.requiresExplicitDisconnect
          ? 'Changer d’emplacement interrompra le VPN pendant la reconnexion.'
          : 'Choisissez un emplacement pour votre prochaine connexion.',
      action: IconButton(
        tooltip: context.tr('Actualiser les emplacements'),
        onPressed: controller.isLoadingLocations
            ? null
            : controller.refreshLocations,
        icon: const Icon(Icons.refresh),
      ),
      trailingSliver: controller.isLoadingLocations || rowCount == 0
          ? const SliverToBoxAdapter()
          : DecoratedSliver(
              decoration: BoxDecoration(
                color: scheme.surface,
                border: Border.all(color: scheme.outlineVariant),
                borderRadius: BorderRadius.circular(10),
              ),
              sliver: SliverPadding(
                padding: const EdgeInsets.all(1),
                sliver: SliverList.separated(
                  key: _listKey,
                  itemCount: rowCount,
                  findItemIndexCallback: showServers
                      ? (key) =>
                            key is _ServerKey ? serverIndices[key.value] : null
                      : null,
                  separatorBuilder: (_, _) => const Divider(height: 1),
                  itemBuilder: (_, index) {
                    final row = rowAt(index);
                    const corner = Radius.circular(9);
                    return ClipRRect(
                      key: showServers
                          ? _ServerKey(visibleLocations[index].id)
                          : null,
                      clipBehavior: index > 0 && index < rowCount - 1
                          ? Clip.none
                          : Clip.antiAlias,
                      borderRadius: BorderRadius.vertical(
                        top: index == 0 ? corner : Radius.zero,
                        bottom: index == rowCount - 1 ? corner : Radius.zero,
                      ),
                      child: row,
                    );
                  },
                ),
              ),
            ),
      semanticChildCount: controller.isLoadingLocations ? 0 : rowCount,
      child: controller.isLoadingLocations
          ? const Center(
              child: Padding(
                padding: EdgeInsets.all(72),
                child: CircularProgressIndicator(),
              ),
            )
          : !controller.apiReachable && ordered.isEmpty
          ? _NoticeCard(
              icon: Icons.cloud_off_outlined,
              title: 'Service indisponible',
              message:
                  'La liste des emplacements ne peut pas être chargée pour le moment.',
              actionLabel: 'Réessayer',
              onAction: controller.refreshLocations,
            )
          : ordered.isEmpty && controller.locations.isEmpty
          ? const _NoticeCard(
              icon: Icons.public_off_outlined,
              title: 'Aucun emplacement disponible',
              message:
                  'Revenez dans quelques instants ou contactez l’assistance.',
            )
          : ordered.isEmpty
          ? noCompatibleLocation
          : Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (controller.preferredLocation(ordered) == null) ...[
                  noCompatibleLocation,
                  const SizedBox(height: 12),
                ],
                Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: scheme.surface,
                    border: Border.all(color: scheme.outlineVariant),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Builder(
                    builder: (context) {
                      // Wait until the catalogue is displayed, even if it
                      // was still loading when Ctrl+F was pressed.
                      _focusSearchIfRequested();
                      final search = TextField(
                        key: const ValueKey('location-search'),
                        controller: _searchController,
                        focusNode: _searchFocus,
                        onChanged: (value) {
                          setState(() => _query = value);
                          _scrollToTop();
                        },
                        decoration: InputDecoration(
                          labelText: context.tr('Rechercher un emplacement'),
                          hintText: context.tr('Ville, pays ou serveur'),
                          prefixIcon: const Icon(Icons.search),
                          suffixIcon: _query.isEmpty
                              ? null
                              : IconButton(
                                  tooltip: context.tr('Effacer la recherche'),
                                  onPressed: () {
                                    _searchController.clear();
                                    setState(() => _query = '');
                                    _scrollToTop();
                                  },
                                  icon: const Icon(Icons.close),
                                ),
                        ),
                      );
                      final gold = AppTheme.premiumFor(context);
                      final filters =
                          _SettingsSegmentedControl<_LocationFilter>(
                            segments: [
                              ButtonSegment(
                                value: _LocationFilter.all,
                                icon: const Icon(Icons.public, size: 18),
                                label: Text(
                                  '${context.tr('Tous')} · ${ordered.length}',
                                  key: const ValueKey('location-filter-all'),
                                ),
                              ),
                              ButtonSegment(
                                value: _LocationFilter.favorites,
                                icon: const Icon(Icons.star_outline, size: 18),
                                label: Text(
                                  '${context.tr('Favoris')} · $favoriteCount',
                                  key: const ValueKey(
                                    'location-filter-favorites',
                                  ),
                                ),
                              ),
                              ButtonSegment(
                                value: _LocationFilter.p2p,
                                tooltip: context.tr('P2P autorisé'),
                                icon: Icon(
                                  Icons.swap_vert,
                                  size: 18,
                                  color: gold,
                                ),
                                label: Text(
                                  'P2P · $p2pCount',
                                  key: const ValueKey('location-filter-p2p'),
                                ),
                              ),
                            ],
                            selected: {_filter},
                            showSelectedIcon: true,
                            onSelectionChanged: (selection) {
                              setState(() {
                                _filter = selection.single;
                                // A filter lists servers of every country, so
                                // returning to Tous starts from all countries.
                                _countryCode = null;
                                _city = null;
                              });
                              _scrollToTop();
                            },
                          );
                      return Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [search, const SizedBox(height: 12), filters],
                      );
                    },
                  ),
                ),
                const SizedBox(height: 24),
                for (final error in controller.locationSettingsErrors) ...[
                  _NoticeCard(
                    icon: Icons.error_outline,
                    title: 'À vérifier',
                    message: error,
                  ),
                  const SizedBox(height: 12),
                ],
                if (!filtering && country != null) ...[
                  Wrap(
                    spacing: 4,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      TextButton.icon(
                        key: const ValueKey('location-back-countries'),
                        onPressed: () => _navigate(),
                        // Icons.arrow_back mirrors itself in RTL
                        // (matchTextDirection): never swap it by hand.
                        icon: const Icon(Icons.arrow_back, size: 18),
                        label: Text(context.tr('Tous les pays')),
                      ),
                      if (city != null)
                        TextButton(
                          key: const ValueKey('location-back-cities'),
                          onPressed: () =>
                              _navigate(countryCode: country.countryCode),
                          child: Text(
                            _countryName(context, country.countryCode),
                          ),
                        ),
                      Text(
                        city?.city ??
                            _countryName(context, country.countryCode),
                        style: Theme.of(context).textTheme.titleMedium
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                ],
                Padding(
                  padding: const EdgeInsetsDirectional.only(start: 4, end: 4),
                  child: Wrap(
                    spacing: 16,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(
                        listTitle,
                        key: const ValueKey('location-list-title'),
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      Text(
                        strings.serverCount(visibleLocations.length),
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 12),
                if (rowCount == 0)
                  _NoticeCard(
                    icon: Icons.search_off_outlined,
                    title: 'Aucun emplacement trouvé',
                    message:
                        'Essayez une autre ville, un autre pays ou un autre nom de serveur.',
                    actionLabel: _filter == _LocationFilter.all ? null : 'Tous',
                    onAction: _filter == _LocationFilter.all
                        ? null
                        : () {
                            setState(() => _filter = _LocationFilter.all);
                            _scrollToTop();
                          },
                  ),
              ],
            ),
    );
  }
}

/// Two independent controls: selecting never drills down, opening never
/// changes the selected server or starts a VPN operation.
class _LocationGroupRow extends StatelessWidget {
  const _LocationGroupRow({
    required this.selectionKey,
    required this.expansionKey,
    required this.countryCode,
    required this.name,
    required this.count,
    required this.candidateLabel,
    required this.selected,
    required this.p2pAllowed,
    required this.onSelect,
    required this.selectionLabel,
    required this.openLabel,
    required this.openTooltip,
    required this.onOpen,
  });

  final Key selectionKey;
  final Key expansionKey;
  final String countryCode;
  final String name;
  final String count;
  final String candidateLabel;
  final bool selected;

  /// Whether the server this row selects allows P2P traffic.
  final bool p2pAllowed;
  final VoidCallback? onSelect;
  final String selectionLabel;
  final String openLabel;
  final String openTooltip;
  final VoidCallback onOpen;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    return LayoutBuilder(
      builder: (context, constraints) {
        final compact =
            constraints.maxWidth < 600 ||
            MediaQuery.textScalerOf(context).scale(14) > 18;
        final countLabel = Text(
          count,
          style: theme.textTheme.bodySmall?.copyWith(
            color: scheme.onSurfaceVariant,
          ),
        );
        // The badge follows the last word when a long name wraps.
        final nameLabel = Text.rich(
          TextSpan(
            text: name,
            children: [
              if (p2pAllowed)
                const WidgetSpan(
                  alignment: PlaceholderAlignment.middle,
                  child: Padding(
                    padding: EdgeInsetsDirectional.only(start: 8),
                    child: _P2pBadge(),
                  ),
                ),
            ],
          ),
          style: theme.textTheme.titleMedium?.copyWith(
            fontWeight: FontWeight.w700,
          ),
        );
        return IntrinsicHeight(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Expanded(
                child: Semantics(
                  button: true,
                  enabled: onSelect != null,
                  selected: selected,
                  label:
                      '$selectionLabel, $candidateLabel${p2pAllowed ? ', ${context.tr('P2P autorisé')}' : ''}, $count',
                  onTap: onSelect,
                  excludeSemantics: true,
                  child: Material(
                    color: selected
                        ? scheme.primaryContainer
                        : Colors.transparent,
                    child: DecoratedBox(
                      decoration: BoxDecoration(
                        border: BorderDirectional(
                          start: BorderSide(
                            color: selected
                                ? AppTheme.signal
                                : Colors.transparent,
                            width: 3,
                          ),
                        ),
                      ),
                      child: InkWell(
                        key: selectionKey,
                        onTap: onSelect,
                        child: Padding(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 16,
                            vertical: 16,
                          ),
                          child: Row(
                            children: [
                              _CountryFlag(
                                countryCode: countryCode,
                                width: 36,
                                height: 24,
                              ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Column(
                                  mainAxisAlignment: MainAxisAlignment.center,
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    if (compact) ...[
                                      nameLabel,
                                      const SizedBox(height: 4),
                                      countLabel,
                                    ] else
                                      Row(
                                        children: [
                                          Expanded(child: nameLabel),
                                          const SizedBox(width: 12),
                                          Flexible(child: countLabel),
                                        ],
                                      ),
                                    const SizedBox(height: 8),
                                    Text(
                                      candidateLabel,
                                      style: theme.textTheme.bodySmall
                                          ?.copyWith(
                                            color: scheme.onSurfaceVariant,
                                          ),
                                    ),
                                  ],
                                ),
                              ),
                              const SizedBox(width: 8),
                              // The slot stays reserved so the count column
                              // lines up on selected and unselected rows.
                              if (selected)
                                Icon(
                                  Icons.check_circle,
                                  size: 20,
                                  color: scheme.onPrimaryContainer,
                                )
                              else
                                const SizedBox(width: 20),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
              VerticalDivider(
                width: 1,
                thickness: 1,
                color: scheme.outlineVariant,
              ),
              if (compact)
                Padding(
                  padding: const EdgeInsets.all(8),
                  child: IconButton(
                    key: expansionKey,
                    tooltip: openTooltip,
                    onPressed: onOpen,
                    // Mirrored in RTL by matchTextDirection.
                    icon: const Icon(Icons.chevron_right, size: 20),
                  ),
                )
              else
                SizedBox(
                  width: 124,
                  child: Tooltip(
                    message: openTooltip,
                    child: TextButton(
                      key: expansionKey,
                      onPressed: onOpen,
                      style: TextButton.styleFrom(
                        minimumSize: const Size(48, 56),
                        padding: const EdgeInsets.all(12),
                        shape: const RoundedRectangleBorder(),
                      ),
                      child: Row(
                        mainAxisAlignment: MainAxisAlignment.center,
                        children: [
                          Flexible(
                            child: Text(openLabel, textAlign: TextAlign.center),
                          ),
                          const SizedBox(width: 4),
                          // Mirrored in RTL by matchTextDirection.
                          const Icon(Icons.chevron_right, size: 20),
                        ],
                      ),
                    ),
                  ),
                ),
            ],
          ),
        );
      },
    );
  }
}
