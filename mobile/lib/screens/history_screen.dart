import 'package:flutter/material.dart';

import '../models/history_item.dart';
import '../services/api_service.dart';
import '../theme/app_theme.dart';
import '../widgets/empty_state.dart';
import '../widgets/error_banner.dart';
import '../widgets/history_tile.dart';
import 'history_detail_screen.dart';

class HistoryScreen extends StatefulWidget {
  final ApiService apiService;
  final int refreshTick;
  final VoidCallback onOpenScanner;

  const HistoryScreen({
    super.key,
    required this.apiService,
    required this.refreshTick,
    required this.onOpenScanner,
  });

  @override
  State<HistoryScreen> createState() => _HistoryScreenState();
}

class _HistoryScreenState extends State<HistoryScreen> {
  static const int _pageSize = 20;

  String? _selectedFilter; // null = All, 'safe', 'spam', 'phishing'
  List<HistoryItem> _items = const [];
  int _total = 0;
  bool _loading = true;
  bool _loadingMore = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load(reset: true);
  }

  @override
  void didUpdateWidget(covariant HistoryScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.refreshTick != widget.refreshTick) {
      _load(reset: true);
    }
  }

  Future<void> _load({required bool reset}) async {
    if (reset) {
      setState(() {
        _loading = true;
        _error = null;
      });
    } else {
      if (_loadingMore || _items.length >= _total) return;
      setState(() => _loadingMore = true);
    }

    try {
      final offset = reset ? 0 : _items.length;
      final page = await widget.apiService.getHistory(
        limit: _pageSize,
        offset: offset,
        prediction: _selectedFilter,
      );
      if (!mounted) return;
      setState(() {
        _items = reset ? page.items : [..._items, ...page.items];
        _total = page.total;
        _loading = false;
        _loadingMore = false;
      });
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.message;
        _loading = false;
        _loadingMore = false;
      });
    }
  }

  void _selectFilter(String? value) {
    if (_selectedFilter == value) return;
    setState(() => _selectedFilter = value);
    _load(reset: true);
  }

  @override
  Widget build(BuildContext context) {
    final filters = <({String? value, String label})>[
      (value: null, label: _selectedFilter == null ? 'All ($_total)' : 'All'),
      (value: 'safe', label: 'No obvious threats'),
      (value: 'spam', label: 'Spam'),
      (value: 'phishing', label: 'Phishing'),
    ];

    return Scaffold(
      appBar: AppBar(
        title: Row(
          children: [
            Container(
              padding: const EdgeInsets.all(6),
              decoration: BoxDecoration(
                color: AppColors.primary,
                borderRadius: BorderRadius.circular(10),
              ),
              child: const Icon(Icons.history_rounded, color: Colors.white, size: 20),
            ),
            const SizedBox(width: 10),
            const Text('Scan History'),
          ],
        ),
      ),
      body: RefreshIndicator(
        onRefresh: () => _load(reset: true),
        child: ListView(
          padding: const EdgeInsets.all(AppSpacing.md),
          children: [
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: filters.map((f) {
                final selected = _selectedFilter == f.value;
                return ChoiceChip(
                  label: Text(f.label),
                  selected: selected,
                  onSelected: (_) => _selectFilter(f.value),
                  selectedColor: AppColors.primary,
                  labelStyle: TextStyle(
                    color: selected ? Colors.white : AppColors.onSurface,
                    fontWeight: FontWeight.w600,
                    fontSize: 13,
                  ),
                  checkmarkColor: Colors.white,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(999),
                  ),
                );
              }).toList(),
            ),
            const SizedBox(height: AppSpacing.md),

            if (_loading)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 40),
                child: Center(child: CircularProgressIndicator()),
              )
            else if (_error != null)
              ErrorBanner(message: _error!, onRetry: () => _load(reset: true))
            else if (_items.isEmpty)
              EmptyState(
                icon: Icons.history_toggle_off_rounded,
                title: 'No scans found',
                message: _selectedFilter == null
                    ? 'Your past email checks will appear here, newest first, with sensitive details masked.'
                    : 'No scans match the selected filter.',
                actionLabel: _selectedFilter == null ? 'Scan Your First Email' : 'Show All Scans',
                onAction: _selectedFilter == null
                    ? widget.onOpenScanner
                    : () => _selectFilter(null),
              )
            else ...[
              ..._items.map(
                (item) => Padding(
                  padding: const EdgeInsets.only(bottom: AppSpacing.sm),
                  child: HistoryTile(
                    item: item,
                    onTap: () {
                      Navigator.of(context).push(
                        MaterialPageRoute(
                          builder: (_) => HistoryDetailScreen(item: item),
                        ),
                      );
                    },
                  ),
                ),
              ),
              if (_items.length < _total)
                Padding(
                  padding: const EdgeInsets.only(top: AppSpacing.sm),
                  child: OutlinedButton(
                    onPressed: _loadingMore ? null : () => _load(reset: false),
                    child: Text(_loadingMore ? 'Loading...' : 'Load more (${_total - _items.length} left)'),
                  ),
                ),
            ],
          ],
        ),
      ),
    );
  }
}
