import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:mailguard_ai/widgets/risk_badge.dart';
import 'package:mailguard_ai/widgets/url_item.dart';
import 'package:mailguard_ai/models/url_finding.dart';

void main() {
  testWidgets('RiskBadge shows icon and label for each risk level', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: Column(
            children: [
              RiskBadge(riskLevel: 'low'),
              RiskBadge(riskLevel: 'suspicious'),
              RiskBadge(riskLevel: 'high'),
            ],
          ),
        ),
      ),
    );

    expect(find.text('Low Risk'), findsOneWidget);
    expect(find.text('Suspicious'), findsOneWidget);
    expect(find.text('High Risk'), findsOneWidget);
  });

  testWidgets('UrlItem renders plain text URL and flags', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: UrlItem(
            finding: UrlFinding(
              url: 'http://192.0.2.10/verify',
              flags: ['ip_host', 'no_https'],
            ),
          ),
        ),
      ),
    );

    expect(find.text('http://192.0.2.10/verify'), findsOneWidget);
    expect(find.text('Numeric IP host'), findsOneWidget);
    expect(find.text('Not HTTPS'), findsOneWidget);
  });
}
