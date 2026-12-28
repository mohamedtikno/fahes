// فاحص — واجهة واحدة لفحص النطاق: الطبقة الشبكية في _dnschecks.js،
// بيانات التسجيل في _whois.js، قراءة الشهادة في _tlscert.js، والقواعد في _domainrules.js.
// الملف ده بيعيد التصدير بس، عشان المستدعي (scan-url.js والاختبارات) يشوف اسم واحد.

"use strict";

module.exports = Object.assign({},
  require("./_dnschecks"),
  require("./_whois"),
  require("./_tlscert"),
  require("./_domainrules"));
