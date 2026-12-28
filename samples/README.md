# عينات فاحص

كل عينة ملف مستقل، والمقصود إنها تتفحص لوحدها (زي ملف واحد ملصوق) عشان الجدول يبان واضح.

| الملف | اللي جواه | المتوقع |
|---|---|---|
| `vuln-01-password.js` | `dbPassword = "MySecretPass123"` — كلمة سر ثابتة بصيغة شائعة | `secret-password-literal` عالي |
| `vuln-02-apisecret.js` | `apiSecret = "Zx8Kq2Lm9vTa4Rw7"` — توكن عشوائي في متغير camelCase | `secret-assign` عالي |
| `vuln-03-innerhtml-var.js` | `box.innerHTML = comment.body` — قيمة من المستخدم | `xss-innerhtml` عالي + إصلاح جاهز |
| `vuln-04-sql-concat.js` | `"SELECT ... WHERE id = " + req.query.id` | `sqli-concat` عالي |
| `vuln-05-aws-token.js` | `AKIA4Q7Z2XK9PLM3TUVW` | `secret-aws-key` عالي |
| `clean-sample.js` | كود نضيف (textContent، بدون أسرار، بدون http) | صفر إنذارات |
| `clean-try-catch.js` | كل نداءات الشبكة معالجة: `.catch(`، `try/catch`، ودالة `async` معالجة في المستدعي | صفر إنذارات |
| `decoy-static-innerhtml.js` | `innerHTML` بقيمة نص ثابت | صفر إنذار + ملاحظة منخفضة |
| `decoy-escaped-html.js` | `innerHTML` و`document.write` بقيم كلها مهرّبة بدالة `esc` محلية | صفر إنذار + 3 ملاحظات منخفضة |
| `vuln-06-dart-http-no-try.dart` | `http.post` في Dart من غير أي معالجة (الدالة `async` ومفيش جواها `try`) | `net-no-try-dart` متوسط |
| `clean-dart-try-on-catch.dart` | Dart كله معالج: `try` + `on TimeoutException` / `on http.ClientException catch`، و`.catchError(`، و`http.Client()` للبناء بس | صفر إنذارات |

التوكنات وكلمة السر اللي هنا وهمية ومزروعة للاختبار بس. مفيش أي مفتاح حقيقي في المجلد ده.

## التشغيل

```bash
node tests/scan-samples.js
```

النتيجة المتوقعة (وهي اللي الاختبارات بتتحقق منها): 6 من 6 ثغرات مزروعة اتلقطت، 0 إنذارات على التلات عينات السليمة (منهم واحدة Dart)، و0 إنذارات على العينتين الخادعتين (ملاحظات منخفضة بس: 1 و3).


## عينات APK (v1.7)

بتتولّد بالإيد في `tests/apk-generator.js` (ZIP + AndroidManifest.xml ثنائي AXML) وتتكتب في `samples/apk/` بتشغيل `node tests/scan-apk.js`.

| الملف | اللي جواه | المتوقع |
|---|---|---|
| `apk/malicious.apk` | debuggable + allowBackup + cleartext + targetSdk 26 + receiver وprovider مصدَّرين بدون permission + 3 صلاحيات خطرة + توقيع v1 فقط + Flutter/Firebase/AdMob/AppsFlyer | 10 نتائج (عالي 2 · متوسط 8) |
| `apk/clean.apk` | targetSdk 36، debuggable=false، allowBackup=false، cleartext=false، activity launcher بس، إنترنت بس، توقيع v2+v3 | 0 نتائج |
| `apk/clean-utf16-deflated.apk` | نفس النظيف بمانيفست UTF-16 ومضغوط deflate | 0 نتائج |
| `apk/v1-only.apk` | نظيف بس توقيع v1 فقط | `apk-signature-v1-only` متوسط |
| `apk/unsigned.apk` | نظيف من غير أي توقيع | `apk-unsigned` عالي |
| `apk/text-manifest.apk` | مانيفست XML نصي (fallback) | 0 نتائج |
| `apk/not-an-apk.txt` | ملف نصي عادي | مرفوض برسالة عربية |

كل الملفات دي عينات اختبار مصغّرة (أقل من 3 ك.ب) ومفيش فيها أي مفتاح أو توقيع حقيقي.
