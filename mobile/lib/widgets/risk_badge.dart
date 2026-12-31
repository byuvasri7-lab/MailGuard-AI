import 'package:flutter/material.dart';

import '../theme/app_theme.dart';

/// Accessible risk badge that ALWAYS pairs colour + icon + text label (FR-24, NFR-06).
class RiskBadge extends StatelessWidget {
  final String riskLevel;
  final bool solid;

  const RiskBadge({
    super.key,
    required this.riskLevel,
    this.solid = false,
  });

  @override
  Widget build(BuildContext context) {
    final style = _resolve(riskLevel);
    final bg = solid ? style.fg : style.bg;
    final fg = solid ? Colors.white : style.text;
    final iconColor = solid ? Colors.white : style.fg;

    return Semantics(
      label: 'Risk level: ${style.label}',
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(999),
          border: solid ? null : Border.all(color: style.fg.withValues(alpha: 0.25)),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(style.icon, size: 16, color: iconColor),
            const SizedBox(width: 5),
            Text(
              style.label,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: fg,
              ),
            ),
          ],
        ),
      ),
    );
  }

  static _RiskStyle _resolve(String level) {
    switch (level.toLowerCase()) {
      case 'high':
        return const _RiskStyle(
          label: 'High Risk',
          icon: Icons.gpp_bad_rounded,
          fg: AppColors.highRisk,
          bg: AppColors.highRiskContainer,
          text: AppColors.onHighRiskContainer,
        );
      case 'suspicious':
        return const _RiskStyle(
          label: 'Suspicious',
          icon: Icons.warning_amber_rounded,
          fg: AppColors.suspicious,
          bg: AppColors.suspiciousContainer,
          text: AppColors.onSuspiciousContainer,
        );
      default:
        return const _RiskStyle(
          label: 'Low Risk',
          icon: Icons.verified_user_rounded,
          fg: AppColors.lowRisk,
          bg: AppColors.lowRiskContainer,
          text: AppColors.onLowRiskContainer,
        );
    }
  }
}

class _RiskStyle {
  final String label;
  final IconData icon;
  final Color fg;
  final Color bg;
  final Color text;

  const _RiskStyle({
    required this.label,
    required this.icon,
    required this.fg,
    required this.bg,
    required this.text,
  });
}
