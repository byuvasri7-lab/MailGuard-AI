import 'package:flutter/material.dart';

import '../services/api_service.dart';
import 'awareness_screen.dart';
import 'history_screen.dart';
import 'home_screen.dart';
import 'scanner_screen.dart';

class MainShell extends StatefulWidget {
  final ApiService apiService;

  const MainShell({super.key, required this.apiService});

  @override
  State<MainShell> createState() => _MainShellState();
}

class _MainShellState extends State<MainShell> {
  int _index = 0;
  int _refreshTick = 0;

  void _goToTab(int tabIndex) {
    setState(() {
      _index = tabIndex;
      if (tabIndex == 0 || tabIndex == 2) {
        _refreshTick++;
      }
    });
  }

  void _onScanCompleted() {
    setState(() {
      _refreshTick++;
    });
  }

  @override
  Widget build(BuildContext context) {
    final screens = [
      HomeScreen(
        apiService: widget.apiService,
        refreshTick: _refreshTick,
        onOpenScanner: () => _goToTab(1),
      ),
      ScannerScreen(
        apiService: widget.apiService,
        onScanCompleted: _onScanCompleted,
      ),
      HistoryScreen(
        apiService: widget.apiService,
        refreshTick: _refreshTick,
        onOpenScanner: () => _goToTab(1),
      ),
      const AwarenessScreen(),
    ];

    return Scaffold(
      body: IndexedStack(index: _index, children: screens),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _index,
        onDestinationSelected: _goToTab,
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.home_outlined),
            selectedIcon: Icon(Icons.home_rounded),
            label: 'Home',
          ),
          NavigationDestination(
            icon: Icon(Icons.document_scanner_outlined),
            selectedIcon: Icon(Icons.document_scanner_rounded),
            label: 'Scan',
          ),
          NavigationDestination(
            icon: Icon(Icons.history_rounded),
            selectedIcon: Icon(Icons.history_rounded),
            label: 'History',
          ),
          NavigationDestination(
            icon: Icon(Icons.school_outlined),
            selectedIcon: Icon(Icons.school_rounded),
            label: 'Learn',
          ),
        ],
      ),
    );
  }
}
