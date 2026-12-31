import 'url_finding.dart';

class HistoryItem {
  final int id;
  final String subject;
  final String preview;
  final String prediction;
  final String riskLevel;
  final double confidence;
  final List<String> reasons;
  final List<UrlFinding> urls;
  final DateTime createdAt;

  const HistoryItem({
    required this.id,
    required this.subject,
    required this.preview,
    required this.prediction,
    required this.riskLevel,
    required this.confidence,
    required this.reasons,
    required this.urls,
    required this.createdAt,
  });

  factory HistoryItem.fromJson(Map<String, dynamic> json) {
    return HistoryItem(
      id: (json['id'] as num?)?.toInt() ?? 0,
      subject: (json['subject'] ?? '').toString(),
      preview: (json['preview'] ?? '').toString(),
      prediction: (json['prediction'] ?? 'safe').toString().toLowerCase(),
      riskLevel: (json['risk_level'] ?? 'low').toString().toLowerCase(),
      confidence: (json['confidence'] as num?)?.toDouble() ?? 0.0,
      reasons: (json['reasons'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(),
      urls: (json['urls'] as List<dynamic>? ?? const [])
          .map(UrlFinding.fromJson)
          .toList(),
      createdAt: DateTime.tryParse((json['created_at'] ?? '').toString()) ?? DateTime.now(),
    );
  }

  String get displaySubject => subject.trim().isEmpty ? '(No subject)' : subject.trim();
}

class HistoryPage {
  final List<HistoryItem> items;
  final int total;

  const HistoryPage({required this.items, required this.total});
}

class ScanStats {
  final int total;
  final int safe;
  final int spam;
  final int phishing;

  const ScanStats({
    required this.total,
    required this.safe,
    required this.spam,
    required this.phishing,
  });

  factory ScanStats.fromJson(Map<String, dynamic> json) {
    return ScanStats(
      total: (json['total'] as num?)?.toInt() ?? 0,
      safe: (json['safe'] as num?)?.toInt() ?? 0,
      spam: (json['spam'] as num?)?.toInt() ?? 0,
      phishing: (json['phishing'] as num?)?.toInt() ?? 0,
    );
  }

  static const empty = ScanStats(total: 0, safe: 0, spam: 0, phishing: 0);
}
