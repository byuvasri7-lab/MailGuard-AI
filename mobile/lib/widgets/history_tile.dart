import 'package:flutter/material.dart';
import 'package:intl/intl.dart';

import '../models/history_item.dart';
import '../theme/app_theme.dart';
import 'risk_badge.dart';

class HistoryTile extends StatelessWidget {
  final HistoryItem item;
  final bool showPreview;
  final VoidCallback onTap;

  const HistoryTile({
    super.key,
    required this.item,
    required this.onTap,
    this.showPreview = true,
  });

  @override
  Widget build(BuildContext context) {
    final formattedDate = DateFormat('d MMM · h:mm a').format(item.createdAt.toLocal());

    return Card(
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: 72),
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        item.displaySubject,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: Theme.of(context).textTheme.labelLarge?.copyWith(
                              color: AppColors.onSurface,
                              fontSize: 15,
                            ),
                      ),
                      if (showPreview && item.preview.isNotEmpty) ...[
                        const SizedBox(height: 4),
                        Text(
                          item.preview,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                                fontSize: 13,
                              ),
                        ),
                      ],
                      const SizedBox(height: 6),
                      Text(
                        formattedDate,
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 10),
                RiskBadge(riskLevel: item.riskLevel),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
