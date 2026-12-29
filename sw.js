/* فاحص — service worker بسيط.
   الهدف: الصفحة والفحص الساكن يشتغلوا أوفلاين. /api/ دايمًا من الشبكة،
   لأن مراجعة الـ AI وفحص الرابط محتاجين سيرفر. */

const CACHE = "fahes-shell-v1.8";
const SHELL = [
  "./",
  "index.html",
  "styles.css",
  "core.js",
  "app.js",
  "rules.json",
  "manifest.webmanifest",
  "icons/icon-192.svg",
  "icons/icon-512.svg",
  "icons/icon-maskable.svg"
];

const OFFLINE_TEXT = "الحاجة دي محتاجة إنترنت. الفحص الساكن شغال أوفلاين، لكن فحص الرابط ومراجعة الـ AI لأ.";

/* كاش اختياري: لو فشل التخزين، الطلب نفسه بيرجع للمستخدم زي ما هو.
   الفشل هنا مقصود يعدّي من غير رسالة، ومكتوب صراحة بدل بلوك فاضي. */
function keepQuiet(work) {
  return Promise.resolve(work).then(
    function (v) { return v; },
    function () { return null; }
  );
}

function putInCache(key, response) {
  return keepQuiet(caches.open(CACHE).then(function (cache) { return cache.put(key, response); }));
}

self.addEventListener("install", function (event) {
  event.waitUntil(
    keepQuiet(caches.open(CACHE).then(function (cache) { return cache.addAll(SHELL); }))
      .then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener("activate", function (event) {
  event.waitUntil(
    caches.keys()
      .then(function (keys) {
        return Promise.all(keys.filter(function (k) { return k !== CACHE; }).map(function (k) { return caches.delete(k); }));
      })
      .then(function () { return self.clients.claim(); })
  );
});

function offlineResponse() {
  return new Response(OFFLINE_TEXT, { status: 503, headers: { "Content-Type": "text/plain; charset=utf-8" } });
}

self.addEventListener("fetch", function (event) {
  var req = event.request;
  if (req.method !== "GET") return;

  var url;
  try { url = new URL(req.url); } catch (e) { return; }
  if (url.origin !== self.location.origin) return;
  if (url.pathname.indexOf("/api/") !== -1) return;   /* الشبكة بس */

  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req)
        .then(function (res) {
          putInCache("index.html", res.clone());
          return res;
        })
        .catch(function () {
          return caches.match("index.html").then(function (hit) { return hit || caches.match("./"); })
            .then(function (hit) { return hit || offlineResponse(); });
        })
    );
    return;
  }

  event.respondWith(
    caches.match(req).then(function (hit) {
      if (hit) {
        /* الشبكة بتحدّث الكاش في الخلفية، والرد الحالي من الكاش فورًا */
        keepQuiet(fetch(req).then(function (res) {
          if (res && res.ok) putInCache(req, res.clone());
          return res;
        }).catch(function () { return null; }));
        return hit;
      }
      return fetch(req).then(function (res) {
        if (res && res.ok) putInCache(req, res.clone());
        return res;
      }).catch(function () {
        return caches.match("index.html").then(function (r) { return r || offlineResponse(); });
      });
    })
  );
});
