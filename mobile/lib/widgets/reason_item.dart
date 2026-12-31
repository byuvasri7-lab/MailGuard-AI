import 'package:flutter/material.dart';

import '../theme/app_theme.dart';

class ReasonItem extends StatelessWidget {
  final String text;
  final String riskLevel;

  const ReasonItem({
    super.key,
    required this.text,
    required this.riskLevel,
  });

  @override
  Widget build(BuildContext context) {
    final (IconData icon, Color color) = switch (riskLevel.toLowerCase()) {
      'high' => (Icons.warning_amber_rounded, AppColors.highRisk),
      'suspicious' => (Icons.info_outline_rounded, AppColors.suspicious),
      _ => (Icons.check_circle_outline_rounded, AppColors.lowRisk),
    };

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(icon, size: 20, color: color),
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                text,
                style: Theme.of(context).textTheme.bodyMedium,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
