import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../services/api_service.dart';
import '../theme/app_theme.dart';
import '../widgets/error_banner.dart';
import 'result_screen.dart';

class ScannerScreen extends StatefulWidget {
  final ApiService apiService;
  final VoidCallback onScanCompleted;

  const ScannerScreen({
    super.key,
    required this.apiService,
    required this.onScanCompleted,
  });

  @override
  State<ScannerScreen> createState() => _ScannerScreenState();
}

class _ScannerScreenState extends State<ScannerScreen> {
  static const int _maxSubject = 300;
  static const int _maxBody = 10000;

  final _subjectController = TextEditingController();
  final _bodyController = TextEditingController();

  bool _scanning = false;
  String? _subjectError;
  String? _bodyError;
  String? _requestError;

  @override
  void initState() {
    super.initState();
    _subjectController.addListener(() => setState(() {}));
    _bodyController.addListener(() => setState(() {}));
  }

  @override
  void dispose() {
    _subjectController.dispose();
    _bodyController.dispose();
    super.dispose();
  }

  Future<void> _pasteFromClipboard() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final text = data?.text ?? '';
    if (text.isEmpty) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Clipboard is empty.')),
      );
      return;
    }
    setState(() {
      _bodyController.text = text;
      _bodyError = null;
      _requestError = null;
    });
  }

  Future<void> _confirmClear() async {
    if (_subjectController.text.isEmpty && _bodyController.text.isEmpty) {
      return;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Clear email text?'),
        content: const Text('This will remove the subject and message you entered.'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('Cancel'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Clear'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      setState(() {
        _subjectController.clear();
        _bodyController.clear();
        _subjectError = null;
        _bodyError = null;
        _requestError = null;
      });
    }
  }

  Future<void> _submitScan() async {
    if (_scanning) return;

    final subject = _subjectController.text.trim();
    final body = _bodyController.text.trim();

    String? subjectErr;
    String? bodyErr;
    if (subject.length > _maxSubject) {
      subjectErr = 'Subject is too long (max $_maxSubject characters).';
    }
    if (body.isEmpty) {
      bodyErr = 'Enter the email text to scan.';
    } else if (body.length > _maxBody) {
      bodyErr = 'Email body exceeds $_maxBody characters.';
    }

    if (subjectErr != null || bodyErr != null) {
      setState(() {
        _subjectError = subjectErr;
        _bodyError = bodyErr;
        _requestError = null;
      });
      return;
    }

    setState(() {
      _scanning = true;
      _subjectError = null;
      _bodyError = null;
      _requestError = null;
    });

    try {
      final result = await widget.apiService.scanEmail(
        subject: subject,
        body: body,
      );
      if (!mounted) return;
      widget.onScanCompleted();
      Navigator.of(context).push(
        MaterialPageRoute(
          builder: (_) => ResultScreen(result: result),
        ),
      );
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _requestError = e.message;
      });
    } finally {
      if (mounted) {
        setState(() {
          _scanning = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final subjectLen = _subjectController.text.length;
    final bodyLen = _bodyController.text.length;

    return Scaffold(
      appBar: AppBar(
        title: Row(
          children: [
            Container(
              padding: const EdgeInsets.all(6),
              decoration: BoxDecoration(
                color: AppColors.primary,
                borderRadius: BorderRadius.circular(10),
              ),
              child: const Icon(Icons.document_scanner_outlined, color: Colors.white, size: 20),
            ),
            const SizedBox(width: 10),
            const Text('Scan Email'),
          ],
        ),
      ),
      body: Stack(
        children: [
          ListView(
            padding: const EdgeInsets.all(AppSpacing.md),
            children: [
              // Privacy Notice Banner (SRS 11.3)
              Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: AppColors.primaryContainer.withValues(alpha: 0.7),
                  borderRadius: BorderRadius.circular(14),
                ),
                child: const Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(Icons.lock_outline_rounded, size: 20, color: AppColors.primary),
                    SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'Email text is sent to our server for analysis. Full bodies are never saved. Remove passwords or OTPs before pasting.',
                        style: TextStyle(
                          fontSize: 13,
                          color: AppColors.onPrimaryContainer,
                          fontWeight: FontWeight.w500,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: AppSpacing.md),

              if (_requestError != null) ...[
                ErrorBanner(message: _requestError!, onRetry: _submitScan),
                const SizedBox(height: AppSpacing.md),
              ],

              // Subject field
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  Text(
                    'Subject (optional)',
                    style: Theme.of(context).textTheme.labelLarge,
                  ),
                  Text(
                    '$subjectLen / $_maxSubject',
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: subjectLen > _maxSubject
                              ? AppColors.highRisk
                              : AppColors.onSurfaceVariant,
                        ),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              TextField(
                controller: _subjectController,
                enabled: !_scanning,
                textInputAction: TextInputAction.next,
                decoration: InputDecoration(
                  hintText: 'e.g. Account locked',
                  errorText: _subjectError,
                ),
              ),
              const SizedBox(height: AppSpacing.md),

              // Body field header + Paste button
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  Text(
                    'Email Body *',
                    style: Theme.of(context).textTheme.labelLarge,
                  ),
                  FilledButton.tonalIcon(
                    onPressed: _scanning ? null : _pasteFromClipboard,
                    icon: const Icon(Icons.content_paste_rounded, size: 18),
                    label: const Text('Paste'),
                    style: FilledButton.styleFrom(
                      backgroundColor: AppColors.primaryContainer,
                      foregroundColor: AppColors.primary,
                      minimumSize: const Size(48, 40),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              TextField(
                controller: _bodyController,
                enabled: !_scanning,
                minLines: 7,
                maxLines: 12,
                keyboardType: TextInputType.multiline,
                decoration: InputDecoration(
                  hintText: 'Paste or type the email message here...',
                  alignLabelWithHint: true,
                  errorText: _bodyError,
                ),
              ),
              const SizedBox(height: 6),
              Align(
                alignment: Alignment.centerRight,
                child: Text(
                  '$bodyLen / $_maxBody',
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: bodyLen > _maxBody
                            ? AppColors.highRisk
                            : AppColors.onSurfaceVariant,
                      ),
                ),
              ),
              const SizedBox(height: AppSpacing.lg),

              // Action Row (1:2 ratio: Clear : Scan Email)
              Row(
                children: [
                  Expanded(
                    flex: 1,
                    child: OutlinedButton(
                      onPressed: _scanning ? null : _confirmClear,
                      child: const Text('Clear'),
                    ),
                  ),
                  const SizedBox(width: AppSpacing.sm),
                  Expanded(
                    flex: 2,
                    child: ElevatedButton.icon(
                      onPressed: _scanning ? null : _submitScan,
                      icon: const Icon(Icons.shield_outlined, size: 20),
                      label: const Text('Scan Email'),
                    ),
                  ),
                ],
              ),
            ],
          ),

          // Analyzing Overlay (State 4)
          if (_scanning)
            Container(
              color: Colors.white.withValues(alpha: 0.88),
              child: const Center(
                child: Padding(
                  padding: EdgeInsets.all(24),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      CircularProgressIndicator(color: AppColors.primary),
                      SizedBox(height: 18),
                      Text(
                        'Checking email...',
                        style: TextStyle(
                          fontSize: 18,
                          fontWeight: FontWeight.w700,
                          color: AppColors.primary,
                        ),
                      ),
                      SizedBox(height: 6),
                      Text(
                        'Analyzing wording and inspecting links without opening them.',
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          fontSize: 14,
                          color: AppColors.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
        ],
      ),
    );
  }
}
