import 'package:flutter/material.dart';

import 'services/api_service.dart';
import 'screens/splash_screen.dart';
import 'theme/app_theme.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final apiService = ApiService();
  await apiService.loadSavedBaseUrl();
  runApp(MailGuardApp(apiService: apiService));
}

class MailGuardApp extends StatelessWidget {
  final ApiService apiService;

  const MailGuardApp({super.key, required this.apiService});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'MailGuard AI',
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(),
      home: SplashScreen(apiService: apiService),
    );
  }
}
