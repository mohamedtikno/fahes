// عينة 3: innerHTML بقيمة جاية من المستخدم
function renderComment(box, comment) {
  box.innerHTML = comment.body;
}

module.exports = { renderComment };
