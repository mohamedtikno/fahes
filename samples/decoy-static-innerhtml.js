// عينة خادعة: innerHTML بقيمة نصية ثابتة، مش جاية من مستخدم
function showNotice(box) {
  box.innerHTML = "<strong>تنبيه:</strong> راجع بياناتك قبل الحفظ";
}

module.exports = { showNotice };
