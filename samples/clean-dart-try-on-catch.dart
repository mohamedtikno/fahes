// عينة سليمة في Dart: كل نداءات الشبكة معالجة (try / on ... catch / .catchError).
// المتوقع: صفر إنذارات. `http.Client()` لوحده اتبنى هنا وده مش نداء شبكة، فمش بينذر.
import 'dart:async';
import 'dart:io';

import 'package:http/http.dart' as http;

class ChatClient {
  ChatClient({http.Client? client}) : _client = client ?? http.Client();

  final http.Client _client;
  static const String _endpoint = 'https://example.test/api/chat';

  /// النداء مقسوم على أكتر من سطر، ومتحاط بـ try/on catch.
  Future<String> reply(String text) async {
    http.Response response;
    try {
      response = await _client
          .post(
            Uri.parse(_endpoint),
            headers: const <String, String>{'Content-Type': 'application/json'},
            body: '{"text":"$text"}',
          )
          .timeout(const Duration(seconds: 45));
    } on TimeoutException {
      return 'السيرفر اتأخر';
    } on SocketException {
      return 'مفيش إنترنت';
    } on http.ClientException catch (e) {
      return 'خطأ اتصال: $e';
    }
    if (response.statusCode != 200) return 'خطأ ${response.statusCode}';
    return response.body;
  }

  /// معالجة بـ catchError على نفس النداء.
  Future<String> ping() {
    return http
        .get(Uri.parse(_endpoint))
        .then((r) => r.body)
        .catchError((Object e) => 'خطأ: $e');
  }

  /// دالة async وجواها try/catch حوالين النداء.
  Future<int> status() async {
    try {
      final r = await http.get(Uri.parse(_endpoint));
      return r.statusCode;
    } catch (e) {
      return 0;
    }
  }
}
