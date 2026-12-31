import 'package:flutter/material.dart';

import '../models/security_tip.dart';

/// Offline security awareness tip cards (FR-34, FR-35, SRS 14.9).
const List<SecurityTip> kSecurityTips = [
  SecurityTip(
    number: 1,
    title: "Check the sender's full address",
    summary:
        "Display names can be faked easily. Compare the full domain after '@' with the organisation's official email address.",
    example:
        "Example: support@college-fee-pay.example is not the same as your college's real official domain.",
    icon: Icons.alternate_email_rounded,
  ),
  SecurityTip(
    number: 2,
    title: 'Watch for urgency',
    summary:
        'Scammers pressure you to act immediately so you do not stop to verify the message.',
    example:
        'Example: "Account closes in 2 hours! Verify immediately to avoid suspension."',
    icon: Icons.schedule_rounded,
  ),
  SecurityTip(
    number: 3,
    title: 'Inspect links before trusting',
    summary:
        'Be cautious of plain numeric IP addresses, misspelled brand names, shortened links, or addresses containing "@".',
    example:
        'Example: http://bank.com@198.51.100.7/pay actually sends you to 198.51.100.7, not bank.com.',
    icon: Icons.link_rounded,
  ),
  SecurityTip(
    number: 4,
    title: 'Protect passwords and OTPs',
    summary:
        'Genuine banks, colleges, and services will never ask for your password, PIN, or OTP by email.',
    example:
        'Example: "Reply with your 6-digit OTP to complete KYC verification" is always a red flag.',
    icon: Icons.password_rounded,
  ),
  SecurityTip(
    number: 5,
    title: 'Verify prizes and offers',
    summary:
        'Unexpected lotteries, huge discounts, or instant work-from-home income promises are common spam or bait.',
    example:
        'Example: "Congratulations! You won a free laptop. Click now to claim before Friday."',
    icon: Icons.card_giftcard_rounded,
  ),
  SecurityTip(
    number: 6,
    title: 'Report and delete',
    summary:
        'If an email feels suspicious, do not reply or click links. Reach the organisation through its official website or phone number.',
    example:
        'Tip: Report suspicious campus emails to your college IT helpdesk and delete the message.',
    icon: Icons.flag_outlined,
  ),
];
