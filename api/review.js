// فاحص — مراجعة ملف كود واحد بالـ AI على نفس قائمة rules.json
const { generate } = require("./_gemini");
const { codeCatalog, rules } = require("./_catalog");
const aiErrors = require("./_aiErrors");

const MAX_CHARS = 16000;

const SEVERITIES = ["عالي", "متوسط", "منخفض"];

function normSeverity(v) {
  const s = String(v == null ? "" : v).toLowerCase();
  if (/عالي|عالى|high|critical|خطير|مرتفع|حرج/.test(s)) return "عالي";
  if (/متوسط|medium|moderate/.test(s)) return "متوسط";
  if (/منخفض|low|minor|info/.test(s)) return "منخفض";
  return "متوسط";
}

function normCategory(v) {
  return /أمان|امان|security|vuln|ثغرة/i.test(String(v || "")) ? "أمان" : "جودة";
}

function extractJson(text) {
  const t = String(text || "").trim().replace(/^```(?:json)?\s*/i, "").replace(/```\s*$/, "").trim();
  const a = t.indexOf("[");
  const b = t.lastIndexOf("]");
  if (a === -1 || b === -1 || b < a) return null;
  try { return JSON.parse(t.slice(a, b + 1)); } catch (e) { return null; }
}

function knownRuleIds() {
  const ids = {};
  (rules.codeRules || []).forEach((r) => { ids[r.id] = true; });
  (rules.projectRules || []).forEach((r) => { ids[r.id] = true; });
  return ids;
}

function testRelated(it) {
  const text = String(it.problem || "") + " " + String(it.rule || "");
  return /project-tests/i.test(text) || /(مفيش|لا يوجد|بدون|غياب)\s*(أي\s*)?اختبارات|no tests?/i.test(text);
}

function validate(list, path, isProject) {
  const ids = knownRuleIds();
  const out = [];
  let rejected = 0;
  if (!Array.isArray(list)) return { issues: [], rejected: 0, invalid: true };

  list.slice(0, 30).forEach((it) => {
    if (!it || typeof it !== "object") { rejected++; return; }
    const problem = typeof it.problem === "string" ? it.problem.trim() : "";
    const fix = typeof it.fix === "string" ? it.fix.trim() : "";
    const why = typeof it.why === "string" ? it.why.trim() : "";
    if (!problem || !fix) { rejected++; return; }
    if (!isProject && testRelated(it)) { rejected++; return; }
    let line = parseInt(it.line, 10);
    if (!isFinite(line) || line < 0) line = 0;
    const rule = typeof it.rule === "string" && ids[it.rule.trim()] ? it.rule.trim() : "ai";
    out.push({
      file: typeof it.file === "string" && it.file.trim() ? it.file.trim().slice(0, 160) : path,
      line: line,
      severity: normSeverity(it.severity),
      category: normCategory(it.category),
      rule: rule,
      problem: problem.slice(0, 400),
      why: why.slice(0, 1500),
      fix: fix.slice(0, 4000),
      before: typeof it.before === "string" ? it.before.replace(/\s+$/, "").slice(0, 4000) : "",
      after: typeof it.after === "string" ? it.after.replace(/\s+$/, "").slice(0, 4000) : ""
    });
  });

  return { issues: out, rejected, invalid: false };
}

function systemPrompt() {
  return [
    "أنت «فاحص»، مراجع كود عربي متخصص في أمان التطبيقات وجودة الكود.",
    "بتراجع ملف واحد في كل طلب، وبتستخدم قائمة الفحوصات المرفقة كمرجع أساسي.",
    "",
    "قواعد الرد:",
    "1. ردّك JSON array فقط، من غير أي كلام قبله أو بعده، ومن غير ```.",
    "2. كل عنصر فيه الحقول: file, line, severity, category, rule, problem, why, fix.",
    "3. severity واحدة من: عالي، متوسط، منخفض. category واحدة من: أمان، جودة.",
    "4. rule = id القاعدة من القائمة لو المشكلة مطابقة ليها، وإلا \"ai\".",
    "5. line = رقم السطر الحقيقي في الملف اللي بعتّه. لو المشكلة على مستوى الملف كله خليها 0.",
    "6. problem جملة قصيرة محددة، why شرح ليه دي مشكلة وإيه اللي هيحصل، fix كود جاهز للنسخ لو ممكن.",
    "7. اختياري: before (نص الكود الأصلي بالحرف زي ما هو في الملف) و after (البديل) عشان الأداة تعرض الفرق وتطبّق بموافقة المستخدم. before لازم يكون مأخوذ حرفيًا من الملف.",
    "8. ماتخترعش مشاكل. لو الملف نضيف، رد بـ [].",
    "9. أقصى 12 مشكلة، الأهم أولاً. مفيش تكرار لنفس المشكلة على نفس السطر.",
    "10. لو فيه سر (مفتاح/توكن)، اذكر أول 3 حروف بس + *** بدل القيمة الكاملة.",
    "11. ركّز على الأمان الأول: XSS، SQL injection، أوامر النظام، أسرار مكشوفة، CSRF، تحقق صلاحيات، كشف بيانات، إعدادات غير آمنة، وبعدها الجودة.",
    "12. بالعربي المصري البسيط في الشرح.",
    "",
    "قائمة الفحوصات (المصدر: rules.json، إصدار " + (rules.meta && rules.meta.version ? rules.meta.version : "-") + "، آخر تحديث " + (rules.meta && rules.meta.updatedAt ? rules.meta.updatedAt : "-") + "):",
    codeCatalog()
  ].join("\n");
}

function userPrompt(file, context, chars, isProject) {
  const lines = String(file.content || "").split("\n").length;
  const others = (context && context.files ? context.files : []).slice(0, 40);
  const head = [
    "الملف: " + file.path,
    "عدد الأسطر: " + lines + (chars < String(file.content || "").length ? " (اتبعت أول " + chars + " حرف بس)" : ""),
    "باقي ملفات المشروع: " + (others.length ? others.join(", ") : "مفيش")
  ];
  if (isProject) head.push(context && context.hasTests ? "المشروع فيه مجلد اختبارات." : "المشروع مفيهوش مجلد اختبارات.");
  return head.concat([
    "",
    "```",
    String(file.content || "").slice(0, chars),
    "```",
    "",
    "رجّع الـ JSON array دلوقتي."
  ]).join("\n");
}

module.exports = async function handler(req, res) {
  const _aiIp = require("./_ratelimit").ipFromReq(req);
  if (req.method !== "POST") {
    res.status(405).json({ error: "الطريقة دي مش مسموحة" });
    return;
  }

  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch (e) { body = {}; }
  }
  body = body || {};

  const file = body.file || {};
  const path = typeof file.path === "string" ? file.path.slice(0, 160) : "";
  const content = typeof file.content === "string" ? file.content : "";

  if (!path || !content.trim()) {
    res.status(400).json({ error: "محتاج ملف فيه اسم ومحتوى" });
    return;
  }
  if (content.length > 400000) {
    res.status(413).json({ error: "الملف كبير أوي للمراجعة (أقصى 400 كيلوبايت)" });
    return;
  }

  const truncated = content.length > MAX_CHARS;
  const context = body.context || {};
  const listed = Array.isArray(context.files) ? context.files.filter((x) => typeof x === "string" && x.trim()) : [];
  const isProject = listed.length > 1 || context.isProject === true;

  let attempt = 0;
  let lastError = null;

  while (attempt < 2) {
    attempt++;
    try {
      const out = await generate({
        system: systemPrompt(),
        ip: _aiIp,
        prompt: userPrompt({ path, content }, context, MAX_CHARS, isProject) +
          (attempt > 1 ? "\n\nملاحظة: ردك السابق مكانش JSON صالح. رجّع JSON array فقط، من غير أي نص تاني." : ""),
        json: true,
        temperature: attempt === 1 ? 0.2 : 0,
        maxTokens: 4096,
        timeoutMs: 50000
      });

      const parsed = extractJson(out.text);
      if (!parsed) {
        lastError = aiErrors.describe("bad_json");
        continue;
      }

      const checked = validate(parsed, path, isProject);
      if (checked.invalid) {
        lastError = aiErrors.describe("bad_json");
        continue;
      }

      res.status(200).json({
        issues: checked.issues,
        rejected: checked.rejected,
        model: out.model,
        truncated: truncated,
        attempts: attempt,
        ruleSet: (rules.meta && rules.meta.version) || null
      });
      return;
    } catch (e) {
      if (e && e.code === "no_key") {
        const info = aiErrors.describe("no_key");
        res.status(info.status).json({ error: aiErrors.line(info), code: info.code, next: info.next });
        return;
      }
      lastError = aiErrors.toResponse(e);
      break;
    }
  }

  const info = lastError || aiErrors.describe("unknown");
  res.status(info.status || 500).json({ error: info.error + " الخطوة الجاية: " + info.next, code: info.code, next: info.next });
};
