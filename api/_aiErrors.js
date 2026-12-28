// فاحص — أخطاء مراجعة الـ AI: كود واحد، ورسالة عربية فيها السبب والخطوة الجاية.
// مفيش رسالة إنجليزية خامة بتوصل للمستخدم: أي نص جاي من المزوّد بيتحوّل لكود هنا.

const TABLE = {
  no_key: {
    status: 503,
    error: "مراجعة الـ AI مش متفعلة على السيرفر: مفيش مفتاح GEMINI_API_KEY.",
    next: "ضيف المفتاح في Environment Variables على Vercel وأعد النشر، أو كمّل بالفحص الساكن."
  },
  key_invalid: {
    status: 502,
    error: "جوجل رفض مفتاح Gemini.",
    next: "راجع المفتاح في Google AI Studio (من غير مسافات أو علامات زيادة)، وحدّث GEMINI_API_KEY وأعد النشر."
  },
  model_missing: {
    status: 502,
    error: "اسم موديل Gemini مش موجود عند جوجل.",
    next: "راجع متغير GEMINI_MODEL (الافتراضي gemini-3.5-flash-lite) وأعد النشر."
  },
  quota: {
    status: 429,
    error: "حصة Gemini خلصت أو عدد الطلبات كتير دلوقتي.",
    next: "استنى شوية أو جرّب موديل تاني، والفحص الساكن شغال عادي."
  },
  timeout: {
    status: 504,
    error: "الموديل اتأخر عن الوقت المسموح فقفلنا الطلب.",
    next: "جرّب الملف تاني، أو قسّمه لملفات أصغر، أو كمّل بالفحص الساكن."
  },
  empty: {
    status: 502,
    error: "الموديل رجّع رد فاضي.",
    next: "جرّب تاني، ولو اتكرر افحص الملف محليًا."
  },
  network: {
    status: 502,
    error: "مش قادر أوصل لخدمة Gemini من السيرفر.",
    next: "جرّب تاني بعد شوية، والفحص الساكن شغال عادي."
  },
  bad_json: {
    status: 422,
    error: "رد الموديل مش JSON صالح فاترفض.",
    next: "جرّب تاني، ولو اتكرر افحص الملف ده محليًا."
  },
  bad_request: {
    status: 502,
    error: "طلب الموديل اترفض من جوجل.",
    next: "جرّب تاني، ولو اتكرر راجع إعدادات المفتاح والموديل على Vercel."
  },
  unknown: {
    status: 500,
    error: "مراجعة الـ AI وقفت لسبب مش معروف.",
    next: "جرّب تاني، أو كمّل بالفحص الساكن."
  }
};

function describe(code) {
  const row = TABLE[code] || TABLE.unknown;
  return { status: row.status, code: code && TABLE[code] ? code : "unknown", error: row.error, next: row.next };
}

// يحوّل خطأ أي طبقة (الموديل، الشبكة، الرد) لرد عربي جاهز.
function toResponse(e) {
  const code = (e && e.code) || "unknown";
  return describe(code);
}

// من حالة HTTP بتاعة جوجل لكود داخلي.
function codeFromStatus(status, message) {
  const m = String(message || "");
  if (status === 401 || status === 403) return "key_invalid";
  if (status === 429) return "quota";
  if (status === 404) return "model_missing";
  if (status === 400) return /api[\s_-]?key|credential/i.test(m) ? "key_invalid" : "bad_request";
  if (status >= 500) return "network";
  return "bad_request";
}

function line(info) {
  return info.error + " الخطوة الجاية: " + info.next;
}

module.exports = { describe, toResponse, codeFromStatus, line, TABLE };
