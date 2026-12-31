import 'package:flutter/material.dart';

class SecurityTip {
  final int number;
  final String title;
  final String summary;
  final String example;
  final IconData icon;

  const SecurityTip({
    required this.number,
    required this.title,
    required this.summary,
    required this.example,
    required this.icon,
  });
}
