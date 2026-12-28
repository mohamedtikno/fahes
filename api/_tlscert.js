// فاحص — قراءة شهادة TLS بس: اتصال واحد على 443، قراءة الشهادة، وقفل فوري.
//
// الملف ده هو المكان الوحيد في فاحص اللي بيتصل TLS من غير تحقق من الشهادة
// (rejectUnauthorized: false)، وده مقصود: عشان نقدر نقرا شهادة منتهية أو مش
// مطابقة للاسم ونقول للمستخدم إنها كده. الاتصال مابيبعتش أي طلب ومابيتبادلش أي
// بيانات، وبيتقفل في نفس اللحظة. الحكم على الثقة بيتاخد من authorizationError
// اللي طبقة TLS نفسها بترجّعه، ومش من تجاهل التحقق.
// القاعدة config-tls-off مستثنية الملف ده بالنص في rules.json (skipPaths) مع السبب.

"use strict";

const tls = require("tls");

function nz(s) { return String(s == null ? "" : s); }

/* -------------------------------- TLS -------------------------------- */

function parseCertDate(s) {
  const t = Date.parse(nz(s));
  return isFinite(t) ? t : null;
}

function tlsProbe(host, ms) {
  return new Promise(function (resolve) {
    let done = false;
    /* servername بيسيب فاضي للعناوين الرقمية: TLS مابيقبلش SNI لعنوان IP. */
    const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.indexOf(":") !== -1;
    const socket = tls.connect({
      host: host,
      port: 443,
      servername: isIp ? undefined : host,
      rejectUnauthorized: false,
      timeout: ms || 6000
    }, function () {
      if (done) return;
      done = true;
      const cert = (function () {
        try { return socket.getPeerCertificate(true) || {}; } catch (e) { return {}; }
      })();
      const out = {
        ok: true,
        protocol: nz(socket.getProtocol()),
        cipher: socket.getCipher && socket.getCipher() ? nz(socket.getCipher().name) : "",
        authorized: !!socket.authorized,
        authorizationError: socket.authorizationError ? nz(socket.authorizationError) : null,
        issuer: nz(cert.issuer && (cert.issuer.O || cert.issuer.CN)),
        issuerCN: nz(cert.issuer && cert.issuer.CN),
        subject: nz(cert.subject && cert.subject.CN),
        serial: nz(cert.serialNumber),
        validFrom: nz(cert.valid_from),
        validTo: nz(cert.valid_to),
        sanCount: 0,
        san: [],
        selfSigned: false,
        hostnameMatch: null,
        daysLeft: null,
        error: null
      };
      try {
        const san = nz(cert.subjectaltname);
        out.san = san ? san.split(",").map(function (s) { return s.trim().replace(/^DNS:/, ""); }).slice(0, 12) : [];
        out.sanCount = san ? san.split(",").length : 0;
      } catch (e) { out.san = []; }
      try {
        out.selfSigned = nz(cert.issuer && cert.issuer.CN) === nz(cert.subject && cert.subject.CN);
        out.hostnameMatch = !tls.checkServerIdentity(host, cert);
      } catch (e) { out.hostnameMatch = null; }
      const to = parseCertDate(cert.valid_to);
      const from = parseCertDate(cert.valid_from);
      if (to) out.daysLeft = Math.floor((to - Date.now()) / 86400000);
      out.validFromMs = from;
      out.validToMs = to;
      try { socket.destroy(); } catch (e) { /* المقبس ممكن يكون اتقفل خلاص، وده مش خطأ */ }
      resolve(out);
    });
    socket.once("timeout", function () {
      if (done) return;
      done = true;
      try { socket.destroy(); } catch (e) { /* نفس السبب */ }
      resolve({ ok: false, error: "timeout" });
    });
    socket.once("error", function (e) {
      if (done) return;
      done = true;
      resolve({ ok: false, error: nz(e && (e.code || e.message)) || "tls_error" });
    });
  });
}

module.exports = { tlsProbe, parseCertDate };
