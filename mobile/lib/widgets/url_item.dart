import 'package:flutter/material.dart';

import '../models/url_finding.dart';
import '../theme/app_theme.dart';

/// Displays detected URLs strictly as NON-CLICKABLE plain text (FR-22, SR-01).
class UrlItem extends StatelessWidget {
  final UrlFinding finding;

  const UrlItem({super.key, required this.finding});

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              decoration: BoxDecoration(
                color: AppColors.surfaceVariant,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: AppColors.outlineVariant),
              ),
              child: Text(
                finding.url,
                style: const TextStyle(
                  fontSize: 13,
                  color: AppColors.onSurface,
                  fontFamily: 'monospace',
                ),
              ),
            ),
            if (finding.flags.isNotEmpty) ...[
              const SizedBox(height: 10),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: finding.flags.map((flag) {
                  final strong = UrlFinding.isStrongFlag(flag);
                  final bg = strong
                      ? AppColors.highRiskContainer
                      : AppColors.suspiciousContainer;
                  final fg = strong
                      ? AppColors.onHighRiskContainer
                      : AppColors.onSuspiciousContainer;
                  return Container(
                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                    decoration: BoxDecoration(
                      color: bg,
                      borderRadius: BorderRadius.circular(6),
                    ),
                    child: Text(
                      UrlFinding.humanFlagLabel(flag),
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: fg,
                      ),
                    ),
                  );
                }).toList(),
              ),
            ] else ...[
              const SizedBox(height: 8),
              Text(
                'No heuristic warning flags (still verify before trusting).',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ],
          ],
        ),
      ),
    );
  }
}
