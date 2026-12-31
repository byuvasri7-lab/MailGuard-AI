class UrlFinding {
  final String url;
  final List<String> flags;

  const UrlFinding({
    required this.url,
    required this.flags,
  });

  factory UrlFinding.fromJson(dynamic json) {
    if (json is String) {
      return UrlFinding(url: json, flags: const []);
    }
    final map = json as Map<String, dynamic>;
    final rawFlags = map['flags'] as List<dynamic>? ?? const [];
    return UrlFinding(
      url: (map['url'] ?? '').toString(),
      flags: rawFlags.map((e) => e.toString()).toList(),
    );
  }

  static String humanFlagLabel(String flag) {
    switch (flag) {
      case 'ip_host':
        return 'Numeric IP host';
      case 'at_symbol':
        return 'Contains @';
      case 'lookalike_brand':
        return 'Lookalike brand';
      case 'punycode':
        return 'Punycode domain';
      case 'shortener':
        return 'Shortened link';
      case 'many_subdomains':
        return 'Many subdomains';
      case 'no_https':
        return 'Not HTTPS';
      case 'long_url':
        return 'Unusually long';
      case 'unreadable':
        return 'Unreadable link';
      default:
        return flag.replaceAll('_', ' ');
    }
  }

  static bool isStrongFlag(String flag) {
    return flag == 'ip_host' ||
        flag == 'at_symbol' ||
        flag == 'lookalike_brand' ||
        flag == 'punycode';
  }
}
