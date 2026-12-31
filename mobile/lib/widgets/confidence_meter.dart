import 'package:flutter/material.dart';

import '../theme/app_theme.dart';

class ConfidenceMeter extends StatelessWidget {
  final double confidence;
  final String riskLevel;

  const ConfidenceMeter({
    super.key,
    required this.confidence,
    required this.riskLevel,
  });

  @override
  Widget build(BuildContext context) {
    final clamped = confidence.clamp(0.0, 1.0);
    final pct = (clamped * 100).round();
    final Color barColor = switch (riskLevel.toLowerCase()) {
      'high' => AppColors.highRisk,
      'suspicious' => AppColors.suspicious,
      _ => AppColors.lowRisk,
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(
              'Model confidence',
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    fontWeight: FontWeight.w600,
                    fontSize: 13,
                  ),
            ),
            Text(
              '$pct%',
              style: Theme.of(context).textTheme.labelLarge?.copyWith(
                    color: AppColors.onSurface,
                  ),
            ),
          ],
        ),
        const SizedBox(height: 8),
        ClipRRect(
          borderRadius: BorderRadius.circular(999),
          child: LinearProgressIndicator(
            value: clamped,
            minHeight: 8,
            backgroundColor: AppColors.outlineVariant,
            valueColor: AlwaysStoppedAnimation<Color>(barColor),
          ),
        ),
      ],
    );
  }
}
