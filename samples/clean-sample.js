// عينة سليمة: المفروض صفر إنذارات
"use strict";

const MAX_ITEMS = 20;

function clampCount(value) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return 0;
  return Math.min(Math.floor(num), MAX_ITEMS);
}

function renderList(container, items) {
  container.textContent = "";
  items.slice(0, MAX_ITEMS).forEach(function (item) {
    const row = document.createElement("li");
    row.textContent = String(item);
    container.appendChild(row);
  });
}

module.exports = { clampCount, renderList };
