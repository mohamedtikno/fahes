// عينة سليمة: كل نداءات الشبكة معالج أخطاؤها (try/catch أو .catch أو في المستدعي)
function loadRules() {
  return fetch("rules.json", { cache: "no-cache" })
    .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
    .catch(function (e) { return { error: e.message }; });
}

async function reviewOne(file) {
  var r = await fetch("/api/review", { method: "POST", body: JSON.stringify(file) });
  return r.json();
}

async function runReview(files) {
  var out = [];
  for (var i = 0; i < files.length; i++) {
    try {
      out.push(await reviewOne(files[i]));
    } catch (e) {
      out.push({ error: e.message });
    }
  }
  return out;
}

module.exports = { loadRules, runReview };
