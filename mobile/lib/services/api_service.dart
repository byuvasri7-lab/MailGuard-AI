import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';

import '../models/history_item.dart';
import '../models/scan_result.dart';

enum ApiErrorKind {
  offline,
  unreachable,
  timeout,
  validation,
  rateLimited,
  modelUnavailable,
  server,
}

class ApiException implements Exception {
  final ApiErrorKind kind;
  final String message;

  const ApiException(this.kind, this.message);

  @override
  String toString() => message;
}

/// REST API client for the MailGuard AI Flask backend.
///
/// Android Emulator default: http://10.0.2.2:5000
/// Physical phone on same Wi-Fi: http://<your-pc-lan-ip>:5000
/// Configure at runtime from the About screen (saved in SharedPreferences).
class ApiService {
  static const String _baseUrlKey = 'mailguard_api_base_url';
  static const String defaultBaseUrl = 'http://10.0.2.2:5000';
  static const Duration requestTimeout = Duration(seconds: 15);

  final http.Client _client;
  String _baseUrl;

  ApiService({http.Client? client, String? baseUrl})
      : _client = client ?? http.Client(),
        _baseUrl = _normalizeUrl(baseUrl ?? defaultBaseUrl);

  String get baseUrl => _baseUrl;

  static String _normalizeUrl(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return defaultBaseUrl;
    return trimmed.endsWith('/') ? trimmed.substring(0, trimmed.length - 1) : trimmed;
  }

  Future<void> loadSavedBaseUrl() async {
    final prefs = await SharedPreferences.getInstance();
    final saved = prefs.getString(_baseUrlKey);
    if (saved != null && saved.trim().isNotEmpty) {
      _baseUrl = _normalizeUrl(saved);
    }
  }

  Future<void> setBaseUrl(String newUrl) async {
    _baseUrl = _normalizeUrl(newUrl);
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_baseUrlKey, _baseUrl);
  }

  Uri _uri(String path, [Map<String, String>? queryParameters]) {
    return Uri.parse('$_baseUrl$path').replace(queryParameters: queryParameters);
  }

  Future<bool> checkHealth() async {
    try {
      final response = await _client.get(_uri('/health')).timeout(requestTimeout);
      if (response.statusCode == 200) {
        final data = jsonDecode(response.body) as Map<String, dynamic>;
        return data['model_loaded'] == true;
      }
      return false;
    } catch (_) {
      return false;
    }
  }

  Future<ScanResult> scanEmail({
    required String subject,
    required String body,
  }) async {
    try {
      final response = await _client
          .post(
            _uri('/scan'),
            headers: const {'Content-Type': 'application/json; charset=UTF-8'},
            body: jsonEncode({'subject': subject, 'body': body}),
          )
          .timeout(requestTimeout);

      final data = _decodeJson(response.body);
      if (response.statusCode == 200) {
        return ScanResult.fromJson(data);
      }
      throw _mapHttpError(response.statusCode, data);
    } on TimeoutException {
      throw const ApiException(
        ApiErrorKind.timeout,
        'The scan took too long and timed out. Your text has been kept.',
      );
    } on SocketException {
      throw const ApiException(
        ApiErrorKind.unreachable,
        'Could not reach the server. Check your Wi-Fi and that the MailGuard service is running.',
      );
    } on http.ClientException {
      throw const ApiException(
        ApiErrorKind.offline,
        'No connection to the server. Connect to Wi-Fi or mobile data and try again.',
      );
    }
  }

  Future<HistoryPage> getHistory({
    int limit = 20,
    int offset = 0,
    String? prediction,
  }) async {
    final params = <String, String>{
      'limit': limit.toString(),
      'offset': offset.toString(),
    };
    if (prediction != null && prediction.isNotEmpty) {
      params['prediction'] = prediction;
    }
    try {
      final response = await _client
          .get(_uri('/history', params))
          .timeout(requestTimeout);
      final data = _decodeJson(response.body);
      if (response.statusCode == 200) {
        final rawItems = data['items'] as List<dynamic>? ?? const [];
        return HistoryPage(
          items: rawItems
              .map((e) => HistoryItem.fromJson(e as Map<String, dynamic>))
              .toList(),
          total: (data['total'] as num?)?.toInt() ?? 0,
        );
      }
      throw _mapHttpError(response.statusCode, data);
    } on TimeoutException {
      throw const ApiException(
        ApiErrorKind.timeout,
        'Loading history timed out. Please try again.',
      );
    } on SocketException {
      throw const ApiException(
        ApiErrorKind.unreachable,
        'Could not reach the server to load scan history.',
      );
    } on http.ClientException {
      throw const ApiException(
        ApiErrorKind.offline,
        'No connection to the server. Check your network and try again.',
      );
    }
  }

  Future<ScanStats> getStats() async {
    try {
      final response = await _client.get(_uri('/stats')).timeout(requestTimeout);
      if (response.statusCode == 200) {
        return ScanStats.fromJson(_decodeJson(response.body));
      }
      return ScanStats.empty;
    } catch (_) {
      return ScanStats.empty;
    }
  }

  Map<String, dynamic> _decodeJson(String body) {
    try {
      final decoded = jsonDecode(body);
      return decoded is Map<String, dynamic> ? decoded : const {};
    } catch (_) {
      return const {};
    }
  }

  ApiException _mapHttpError(int statusCode, Map<String, dynamic> data) {
    final err = data['error'];
    final serverMessage =
        err is Map<String, dynamic> ? (err['message'] ?? '').toString() : '';

    if (statusCode == 429) {
      return ApiException(
        ApiErrorKind.rateLimited,
        serverMessage.isNotEmpty
            ? serverMessage
            : 'Too many requests. Please wait a minute and try again.',
      );
    }
    if (statusCode == 503) {
      return ApiException(
        ApiErrorKind.modelUnavailable,
        serverMessage.isNotEmpty
            ? serverMessage
            : 'The detection model is not loaded on the server yet.',
      );
    }
    if (statusCode == 400 || statusCode == 413 || statusCode == 415) {
      return ApiException(
        ApiErrorKind.validation,
        serverMessage.isNotEmpty ? serverMessage : 'Invalid email input.',
      );
    }
    return ApiException(
      ApiErrorKind.server,
      serverMessage.isNotEmpty
          ? serverMessage
          : 'Something went wrong on the server. Please try again.',
    );
  }
}
