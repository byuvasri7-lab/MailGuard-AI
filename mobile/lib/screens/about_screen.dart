import 'package:flutter/material.dart';

import '../services/api_service.dart';
import '../theme/app_theme.dart';

class AboutScreen extends StatefulWidget {
  final ApiService apiService;

  const AboutScreen({super.key, required this.apiService});

  @override
  State<AboutScreen> createState() => _AboutScreenState();
}

class _AboutScreenState extends State<AboutScreen> {
  late final TextEditingController _urlController;
  String? _statusMessage;
  bool _checking = false;

  @override
  void initState() {
    super.initState();
    _urlController = TextEditingController(text: widget.apiService.baseUrl);
  }

  @override
  void dispose() {
    _urlController.dispose();
    super.dispose();
  }

  Future<void> _saveAndTest() async {
    setState(() {
      _checking = true;
      _statusMessage = null;
    });
    await widget.apiService.setBaseUrl(_urlController.text);
    final loaded = await widget.apiService.checkHealth();
    if (!mounted) return;
    setState(() {
      _checking = false;
      _statusMessage = loaded
          ? 'Connected! Server is healthy and the ML model is loaded.'
          : 'Could not confirm model status. Make sure the Flask server is running and reachable.';
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('About MailGuard AI')),
      body: ListView(
        padding: const EdgeInsets.all(AppSpacing.md),
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('MailGuard AI v1.0.0', style: Theme.of(context).textTheme.titleMedium),
                  const SizedBox(height: 6),
                  Text(
                    'A college-level Android email safety assistant that classifies pasted email text as Safe, Spam, or Phishing and inspects links without ever opening them.',
                    style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                          color: AppColors.onSurfaceVariant,
                        ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: AppSpacing.md),

          _SectionCard(
            title: 'How the detection works',
            body:
                'Text is normalised and analysed with a TF-IDF + Logistic Regression machine learning pipeline trained on three classes (safe, spam, phishing). In parallel, static URL heuristics flag suspicious patterns such as numeric IP hosts, "@" symbols, punycode, URL shorteners, many subdomains, lookalike brands, and plain HTTP links.',
          ),
          const SizedBox(height: AppSpacing.sm),

          _SectionCard(
            title: 'Limitations & mistakes',
            body:
                '• False positive: a genuine urgent email may look like phishing and get flagged.\n'
                '• False negative: a clever or brand-new scam email may slip through as "No obvious threats found".\n'
                '• Always treat results as guidance, never a guarantee.',
          ),
          const SizedBox(height: AppSpacing.sm),

          _SectionCard(
            title: 'Privacy & demo mode',
            body:
                'Only the subject, a short masked preview (60 characters max), verdict, reasons, and masked URLs are saved in scan history. Full email bodies, passwords, and OTPs are never stored.\n\n'
                'Note: This demo build uses shared history without user accounts. Before real deployment, enable HTTPS and user authentication.',
          ),
          const SizedBox(height: AppSpacing.md),

          // Configurable Server URL for emulator / physical phone demos
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Server Connection (Demo)', style: Theme.of(context).textTheme.titleMedium),
                  const SizedBox(height: 6),
                  Text(
                    'Android emulator: http://10.0.2.2:5000\nPhysical phone (same Wi-Fi): http://<PC-IP>:5000',
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: _urlController,
                    keyboardType: TextInputType.url,
                    decoration: const InputDecoration(
                      labelText: 'API Base URL',
                      hintText: 'http://10.0.2.2:5000',
                    ),
                  ),
                  const SizedBox(height: 10),
                  ElevatedButton(
                    onPressed: _checking ? null : _saveAndTest,
                    child: Text(_checking ? 'Checking...' : 'Save & Test Connection'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 10),
                    Text(
                      _statusMessage!,
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: AppColors.primary,
                            fontWeight: FontWeight.w600,
                          ),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _SectionCard extends StatelessWidget {
  final String title;
  final String body;

  const _SectionCard({required this.title, required this.body});

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(title, style: Theme.of(context).textTheme.labelLarge?.copyWith(color: AppColors.primary)),
            const SizedBox(height: 6),
            Text(
              body,
              style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                    color: AppColors.onSurfaceVariant,
                  ),
            ),
          ],
        ),
      ),
    );
  }
}
