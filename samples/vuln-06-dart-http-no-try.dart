// عينة 6: نداء شبكة في Dart من غير أي معالجة أخطاء (net-no-try-dart)
// المتوقع: إنذار واحد «نداء شبكة في Dart من غير معالجة أخطاء».
import 'package:http/http.dart' as http;

Future<String> loadGreeting(String name) async {
  final res = await http.post(
    Uri.parse('https://example.test/api/hello'),
    headers: const <String, String>{'Content-Type': 'application/json'},
    body: '{"name":"$name"}',
  );
  return res.body;
}
