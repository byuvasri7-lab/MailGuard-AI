import 'package:flutter/material.dart';

import '../models/history_item.dart';
import '../services/api_service.dart';
import '../theme/app_theme.dart';
import '../widgets/empty_state.dart';
import '../widgets/error_banner.dart';
import '../widgets/history_tile.dart';
import '../widgets/stat_card.dart';
import 'about_screen.dart';
import 'history_detail_screen.dart';

class HomeScreen extends StatefulWidget {
  final ApiService apiService;
  final int refreshTick;
  final VoidCallback onOpenScanner;

  const HomeScreen({
    super.key,
    required this.apiService,
    required this.refreshTick,
    required this.onOpenScanner,
  });

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  ScanStats _stats = ScanStats.empty;
  List<HistoryItem> _recent = const [];
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(covariant HomeScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.refreshTick != widget.refreshTick) {
      _load();
    }
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final results = await Future.wait([
        widget.apiService.getStats(),
        widget.apiService.getHistory(limit: 3, offset: 0),
      ]);
      if (!mounted) return;
      final stats = results[0] as ScanStats;
      final page = results[1] as HistoryPage;
      setState(() {
        _stats = stats.total > 0 ? stats : _stats;
        _recent = page.items;
        _loading = false;
      });
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.message;
        _loading = false;
      });
    }
  }

  void _openAbout() {
    Navigator.of(context).push(
      MaterialPageRoute(
        builder: (_) => AboutScreen(apiService: widget.apiService),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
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
              child: const Icon(Icons.shield_outlined, color: Colors.white, size: 20),
            ),
            const SizedBox(width: 10),
            const Text('MailGuard AI'),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'About MailGuard AI',
            icon: const Icon(Icons.info_outline_rounded),
            onPressed: _openAbout,
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: _load,
        child: ListView(
          padding: const EdgeInsets.all(AppSpacing.md),
          children: [
            // Hero Scan CTA card
            Card(
              child: Padding(
                padding: const EdgeInsets.all(20),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Check a suspicious email',
                      style: Theme.of(context).textTheme.headlineMedium,
                    ),
                    const SizedBox(height: 8),
                    Text(
                      'Paste an email subject and message to spot spam, phishing, and risky links in seconds.',
                      style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                            color: AppColors.onSurfaceVariant,
                          ),
                    ),
                    const SizedBox(height: 18),
                    ElevatedButton.icon(
                      onPressed: widget.onOpenScanner,
                      icon: const Icon(Icons.document_scanner_outlined, size: 20),
                      label: const Text('Scan an Email'),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: AppSpacing.lg),

            // Security Summary stats
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  'Security Summary',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                Text(
                  '${_stats.total} total scans',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ],
            ),
            const SizedBox(height: AppSpacing.sm),
            Row(
              children: [
                Expanded(
                  child: StatCard(
                    count: _stats.safe,
                    label: 'No obvious threats',
                    accentColor: AppColors.lowRisk,
                  ),
                ),
                const SizedBox(width: AppSpacing.sm),
                Expanded(
                  child: StatCard(
                    count: _stats.spam,
                    label: 'Spam',
                    accentColor: AppColors.suspicious,
                  ),
                ),
                const SizedBox(width: AppSpacing.sm),
                Expanded(
                  child: StatCard(
                    count: _stats.phishing,
                    label: 'Phishing',
                    accentColor: AppColors.highRisk,
                  ),
                ),
              ],
            ),
            const SizedBox(height: AppSpacing.lg),

            // Recent Scans
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  'Recent Scans',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                Text(
                  'Latest 3',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ],
            ),
            const SizedBox(height: AppSpacing.sm),

            if (_loading)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 28),
                child: Center(child: CircularProgressIndicator()),
              )
            else if (_error != null)
              ErrorBanner(message: _error!, onRetry: _load)
            else if (_recent.isEmpty)
              EmptyState(
                icon: Icons.inbox_outlined,
                title: 'No scans yet',
                message:
                    'Your past email checks will appear here, newest first, with sensitive details masked.',
                actionLabel: 'Scan Your First Email',
                onAction: widget.onOpenScanner,
              )
            else
              ..._recent.map(
                (item) => Padding(
                  padding: const EdgeInsets.only(bottom: AppSpacing.sm),
                  child: HistoryTile(
                    item: item,
                    showPreview: false,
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
          ],
        ),
      ),
    );
  }
}
