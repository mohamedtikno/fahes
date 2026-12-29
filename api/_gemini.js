// فاحص — نداء Gemini المشترك. المفتاح بييجي من متغير بيئة على Vercel بس.
// كل خطأ هنا بيطلع بكود عربي مفهوم (شوف _aiErrors.js)، مش بنص إنجليزي خام.

const { describe, codeFromStatus, line } = require("./_aiErrors");
const rl = require("./_ratelimit");

const MODEL = process.env.GEMINI_MODEL || "gemini-3.5-flash-lite";

function err(code) {
  const info = describe(code);
  const e = new Error(line(info));
  e.code = info.code;
  return e;
}

async function generate(opts) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw err("no_key");

  if (opts && opts.ip) {
    const gate = rl.allow(String(opts.ip));
    if (!gate.ok) {
      const e = new Error("عدد الفحوصات بالذكاء الاصطناعي اتعدّى الحد. جرّب تاني بعد " + gate.retryInMin + " دقيقة.");
      e.code = "ai_ratelimit";
      throw e;
    }
  }

  const url = "https://generativelanguage.googleapis.com/v1beta/models/" +
    encodeURIComponent(MODEL) + ":generateContent?key=" + encodeURIComponent(key);

  const generationConfig = {
    temperature: typeof opts.temperature === "number" ? opts.temperature : 0.2,
    maxOutputTokens: opts.maxTokens || 4096
  };
  if (opts.json) generationConfig.responseMimeType = "application/json";

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs || 50000);

  try {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: ctrl.signal,
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: opts.system || "" }] },
        contents: [{ role: "user", parts: [{ text: opts.prompt || "" }] }],
        generationConfig
      })
    });

    const data = await r.json().catch(() => ({}));

    if (!r.ok) {
      const raw = (data && data.error && data.error.message) || "";
      throw err(codeFromStatus(r.status, raw));
    }

    const cand = data && data.candidates && data.candidates[0];
    const text = cand && cand.content && cand.content.parts
      ? cand.content.parts.map((p) => p.text || "").join("")
      : "";

    if (!text.trim()) throw err("empty");

    return { text: text.trim(), model: MODEL };
  } catch (e) {
    if (e && e.code) throw e;
    if (e && e.name === "AbortError") throw err("timeout");
    throw err("network");
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { generate, MODEL };
