// فاحص — حد لنداءات الذكاء الاصطناعي (حماية من الإساءة والفاتورة)
// نافذة زمنية بسيطة في الذاكرة لكل IP؛ على Vercel كل نسخة (instance) لها عدّادها، فالحد تقريبي بس بيمنع الإساءة المتكررة.

const WINDOW_MS = 10 * 60 * 1000; // 10 دقايق
const MAX_PER_WINDOW = 12;         // 12 نداء AI لكل IP في النافذة
const MAX_KEYS = 5000;             // حد للذاكرة

const buckets = new Map();

function ipFromReq(req) {
  const h = (req && req.headers) || {};
  const fwd = String(h["x-forwarded-for"] || "").split(",")[0].trim();
  return fwd || String(h["x-real-ip"] || (req && req.socket && req.socket.remoteAddress) || "unknown");
}

function allow(ip) {
  const now = Date.now();
  if (buckets.size > MAX_KEYS) buckets.clear();
  const arr = (buckets.get(ip) || []).filter((t) => now - t < WINDOW_MS);
  if (arr.length >= MAX_PER_WINDOW) {
    buckets.set(ip, arr);
    const waitMin = Math.ceil((WINDOW_MS - (now - arr[0])) / 60000);
    return { ok: false, retryInMin: Math.max(1, waitMin) };
  }
  arr.push(now);
  buckets.set(ip, arr);
  return { ok: true, remaining: MAX_PER_WINDOW - arr.length };
}

module.exports = { allow, ipFromReq, MAX_PER_WINDOW, WINDOW_MS };
