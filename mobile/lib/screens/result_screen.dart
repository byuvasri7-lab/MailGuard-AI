import 'package:flutter/material.dart';

import '../models/scan_result.dart';
import '../theme/app_theme.dart';
import '../widgets/confidence_meter.dart';
import '../widgets/reason_item.dart';
import '../widgets/risk_badge.dart';
import '../widgets/url_item.dart';

/// Result screen structured for 3-second comprehension:
/// Verdict & Risk -> Confidence -> What to do -> Why -> Links -> Disclaimer.
class ResultScreen extends StatelessWidget {
  final ScanResult result;

  const ResultScreen({super.key, required this.result});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Result')),
      body: ListView(
        padding: const EdgeInsets.all(AppSpacing.md),
        children: [
          // 1. Verdict & Confidence Card
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    crossAxisAlignment: CrossAxisAlignment.center,
                    children: [
                      RiskBadge(riskLevel: result.riskLevel, solid: true),
                      Flexible(
                        child: Text(
                          result.verdictDisplayLabel,
                          textAlign: TextAlign.right,
                          style: Theme.of(context).textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.w700,
                              ),
                        ),
                      ),
                    ],
                  ),
                  if (result.threatScore != null) ...[
                    const SizedBox(height: 16),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        Text(
                          'Risk percentage (Threat score)',
                          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                                fontWeight: FontWeight.w700,
                                fontSize: 13,
                              ),
                        ),
                        Text(
                          '${result.threatScore}%',
                          style: Theme.of(context).textTheme.labelLarge,
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    ClipRRect(
                      borderRadius: BorderRadius.circular(999),
                      child: LinearProgressIndicator(
                        value: (result.threatScore!.clamp(0, 100)) / 100.0,
                        minHeight: 8,
                        backgroundColor: AppColors.outlineVariant,
                        valueColor: AlwaysStoppedAnimation<Color>(
                          switch (result.riskLevel.toLowerCase()) {
                            'high' => AppColors.highRisk,
                            'suspicious' => AppColors.suspicious,
                            _ => AppColors.lowRisk,
                          },
                        ),
                      ),
                    ),
                  ],
                  const SizedBox(height: 16),
                  ConfidenceMeter(
                    confidence: result.confidence,
                    riskLevel: result.riskLevel,
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: AppSpacing.md),

          // 2. Detected Suspicious Keywords
          Text(
            'Detected suspicious keywords',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: AppSpacing.sm),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: result.suspiciousKeywords.isEmpty
                  ? const Text(
                      'No suspicious keywords detected.',
                      style: TextStyle(color: AppColors.onSurfaceVariant),
                    )
                  : Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: result.suspiciousKeywords.map((kw) {
                        return Container(
                          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                          decoration: BoxDecoration(
                            color: result.riskLevel == 'high'
                                ? AppColors.highRiskContainer
                                : AppColors.suspiciousContainer,
                            borderRadius: BorderRadius.circular(8),
                          ),
                          child: Text(
                            kw,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                              color: result.riskLevel == 'high'
                                  ? AppColors.onHighRiskContainer
                                  : AppColors.onSuspiciousContainer,
                            ),
                          ),
                        );
                      }).toList(),
                    ),
            ),
          ),
          const SizedBox(height: AppSpacing.lg),

          // 3. Threat Explanation
          Text(
            'Threat explanation',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: AppSpacing.sm),
          ...result.reasons.map(
            (reason) => Padding(
              padding: const EdgeInsets.only(bottom: AppSpacing.sm),
              child: ReasonItem(text: reason, riskLevel: result.riskLevel),
            ),
          ),
          const SizedBox(height: AppSpacing.md),

          // 4. Dynamic Colour-Coded Safety Recommendations (below Threat Explanation)
          Builder(
            builder: (context) {
              final (Color bg, Color fg, Color border, IconData icon, String heading) =
                  switch (result.riskLevel.toLowerCase()) {
                'high' => (
                    AppColors.highRiskContainer,
                    AppColors.onHighRiskContainer,
                    AppColors.highRisk,
                    Icons.gpp_bad_rounded,
                    'High-Risk Warning — Phishing Suspected',
                  ),
                'suspicious' => (
                    AppColors.suspiciousContainer,
                    AppColors.onSuspiciousContainer,
                    AppColors.suspicious,
                    Icons.warning_amber_rounded,
                    'Spam Warning — Proceed with Caution',
                  ),
                _ => (
                    AppColors.lowRiskContainer,
                    AppColors.onLowRiskContainer,
                    AppColors.lowRisk,
                    Icons.verified_user_rounded,
                    'Safety Recommendation — Low Risk',
                  ),
              };
              return Container(
                width: double.infinity,
                padding: const EdgeInsets.all(16),
                decoration: BoxDecoration(
                  color: bg,
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(color: border.withValues(alpha: 0.35)),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(icon, color: border, size: 20),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            heading,
                            style: TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w700,
                              color: fg,
                            ),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    ...result.safetyRecommendations.map(
                      (tip) => Padding(
                        padding: const EdgeInsets.only(bottom: 4),
                        child: Text(
                          '• $tip',
                          style: TextStyle(fontSize: 14, color: fg, height: 1.4),
                        ),
                      ),
                    ),
                  ],
                ),
              );
            },
          ),
          const SizedBox(height: AppSpacing.md),

          // 4. Detected Links (non-clickable plain text)
          Text(
            'Detected links (not clickable)',
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: AppSpacing.sm),
          if (result.urls.isEmpty)
            const Card(
              child: Padding(
                padding: EdgeInsets.all(14),
                child: Row(
                  children: [
                    Icon(Icons.link_off_rounded, color: AppColors.onSurfaceVariant, size: 20),
                    SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'No links found in this email.',
                        style: TextStyle(color: AppColors.onSurfaceVariant),
                      ),
                    ),
                  ],
                ),
              ),
            )
          else
            ...result.urls.map(
              (finding) => Padding(
                padding: const EdgeInsets.only(bottom: AppSpacing.sm),
                child: UrlItem(finding: finding),
              ),
            ),
          if (result.urlsTruncated) ...[
            const SizedBox(height: 4),
            Text(
              'Only the first 20 unique links were analysed.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ],
          const SizedBox(height: AppSpacing.md),

          // 5. Persistent Disclaimer (FR-27)
          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: AppColors.primaryContainer.withValues(alpha: 0.7),
              borderRadius: BorderRadius.circular(12),
            ),
            child: Text(
              '${result.disclaimer} Always double-check unexpected requests.',
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: AppColors.onPrimaryContainer,
              ),
            ),
          ),
          const SizedBox(height: AppSpacing.md),

          // 6. Scan Another Email
          ElevatedButton.icon(
            onPressed: () => Navigator.of(context).pop(),
            icon: const Icon(Icons.refresh_rounded, size: 20),
            label: const Text('Scan Another Email'),
          ),
        ],
      ),
    );
  }
}
