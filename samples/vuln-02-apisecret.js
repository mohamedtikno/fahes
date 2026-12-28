// عينة 2: توكن عشوائي في متغير اسمه apiSecret
const apiSecret = "Zx8Kq2Lm9vTa4Rw7";

function sign(payload) {
  return payload + "." + apiSecret.slice(0, 4);
}

module.exports = { sign };
