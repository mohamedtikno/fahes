// عينة خادعة 2: كل قيمة بتتحط كـ HTML هي نص ثابت أو خارج من دالة تهريب
// المتوقع: 3 ملاحظات منخفضة، وصفر إنذارات (مش ثغرة)
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
  });
}

function renderRow(container, row) {
  var html = '<span class="name">' + esc(row.name) + '</span><span class="age">' + esc(row.age) + "</span>";
  container.innerHTML = html;
}

function renderNotice(box) {
  box.innerHTML = "<strong>تنبيه:</strong> راجع بياناتك قبل الحفظ";
}

function popupPage(file) {
  var w = window.open("", "_blank");
  w.document.write("<!doctype html><title>" + esc(file.name) + "</title><pre>" + esc(file.body) + "</pre>");
  w.document.close();
}

module.exports = { renderRow, renderNotice, popupPage };
