import 'package:flutter/material.dart';
import 'package:intl/intl.dart';

import '../models/history_item.dart';
import '../theme/app_theme.dart';
import '../widgets/confidence_meter.dart';
import '../widgets/reason_item.dart';
import '../widgets/risk_badge.dart';
import '../widgets/url_item.dart';

class HistoryDetailScreen extends StatelessWidget {
  final HistoryItem item;

  const HistoryDetailScreen({super.key, required this.item});

  @override
  Widget build(BuildContext context) {
    final dateStr = DateFormat('d MMM yyyy · h:mm a').format(item.createdAt.toLocal());
    final verdictLabel = switch (item.prediction) {
      'phishing' => 'Phishing',
      'spam' => 'Spam',
      _ => 'No obvious threats found',
    };

    return Scaffold(
      appBar: AppBar(title: const Text('Scan Details')),
      body: ListView(
        padding: const EdgeInsets.all(AppSpacing.md),
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      RiskBadge(riskLevel: item.riskLevel, solid: true),
                      Flexible(
                        child: Text(
                          verdictLabel,
                          textAlign: TextAlign.right,
                          style: Theme.of(context).textTheme.titleMedium,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 14),
                  ConfidenceMeter(
                    confidence: item.confidence,
                    riskLevel: item.riskLevel,
                  ),
                  const SizedBox(height: 14),
                  Text(
                    item.displaySubject,
                    style: Theme.of(context).textTheme.labelLarge,
                  ),
                  const SizedBox(height: 4),
                  Text(
                    dateStr,
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: AppSpacing.md),

          Text(
            'Masked preview',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: AppSpacing.sm),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Text(
                item.preview.isEmpty
                    ? 'No preview stored.'
                    : item.preview,
                style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                      color: AppColors.onSurfaceVariant,
                    ),
              ),
            ),
          ),
          const SizedBox(height: AppSpacing.md),

          if (item.reasons.isNotEmpty) ...[
            Text('Reasons', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: AppSpacing.sm),
            ...item.reasons.map(
              (r) => Padding(
                padding: const EdgeInsets.only(bottom: AppSpacing.sm),
                child: ReasonItem(text: r, riskLevel: item.riskLevel),
              ),
            ),
            const SizedBox(height: AppSpacing.md),
          ],

          Text(
            'Detected links (not clickable)',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: AppSpacing.sm),
          if (item.urls.isEmpty)
            const Card(
              child: Padding(
                padding: EdgeInsets.all(14),
                child: Text(
                  'No links stored for this scan.',
                  style: TextStyle(color: AppColors.onSurfaceVariant),
                ),
              ),
            )
          else
            ...item.urls.map(
              (u) => Padding(
                padding: const EdgeInsets.only(bottom: AppSpacing.sm),
                child: UrlItem(finding: u),
              ),
            ),
          const SizedBox(height: AppSpacing.md),

          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: AppColors.primaryContainer.withValues(alpha: 0.7),
              borderRadius: BorderRadius.circular(12),
            ),
            child: const Text(
              'Guidance only, not a guarantee. Full email bodies are never stored.',
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: AppColors.onPrimaryContainer,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
