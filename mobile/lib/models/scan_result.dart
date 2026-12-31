import 'url_finding.dart';

class ScanResult {
  final int id;
  final String prediction;
  final String riskLevel;
  final double confidence;
  final int? threatScore;
  final List<String> suspiciousKeywords;
  final List<String> reasons;
  final List<UrlFinding> urls;
  final bool urlsTruncated;
  final String recommendedAction;
  final List<String> safetyRecommendations;
  final String disclaimer;
  final DateTime createdAt;

  const ScanResult({
    required this.id,
    required this.prediction,
    required this.riskLevel,
    required this.confidence,
    this.threatScore,
    this.suspiciousKeywords = const [],
    required this.reasons,
    required this.urls,
    required this.urlsTruncated,
    required this.recommendedAction,
    this.safetyRecommendations = const [],
    required this.disclaimer,
    required this.createdAt,
  });

  factory ScanResult.fromJson(Map<String, dynamic> json) {
    final risk = (json['risk_level'] ?? 'suspicious').toString().toLowerCase();
    final rawAdvice = (json['recommended_action'] ?? _defaultAdvice(risk)).toString();
    final rawTips = (json['safety_recommendations'] as List<dynamic>? ?? const [])
        .map((e) => e.toString())
        .toList();
    return ScanResult(
      id: (json['id'] as num?)?.toInt() ?? 0,
      prediction: (json['prediction'] ?? 'safe').toString().toLowerCase(),
      riskLevel: risk,
      confidence: (json['confidence'] as num?)?.toDouble() ?? 0.0,
      threatScore: (json['threat_score'] as num?)?.toInt() ??
          (json['risk_percentage'] as num?)?.toInt(),
      suspiciousKeywords: (json['suspicious_keywords'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(),
      reasons: (json['reasons'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(),
      urls: (json['urls'] as List<dynamic>? ?? const [])
          .map(UrlFinding.fromJson)
          .toList(),
      urlsTruncated: json['urls_truncated'] == true,
      recommendedAction: rawAdvice,
      safetyRecommendations: rawTips.isNotEmpty ? rawTips : [rawAdvice],
      disclaimer: (json['disclaimer'] ?? 'Guidance only, not a guarantee.').toString(),
      createdAt: DateTime.tryParse((json['created_at'] ?? '').toString()) ?? DateTime.now(),
    );
  }

  static String _defaultAdvice(String risk) {
    switch (risk) {
      case 'high':
        return 'Do not click links or reply. Contact the organisation through its official channel.';
      case 'low':
        return 'No obvious threats found. Stay careful with unexpected requests.';
      default:
        return 'Treat with caution and verify the sender before acting.';
    }
  }

  String get verdictDisplayLabel {
    switch (prediction) {
      case 'phishing':
        return 'Phishing';
      case 'spam':
        return 'Spam';
      default:
        return 'No obvious threats found';
    }
  }
}
