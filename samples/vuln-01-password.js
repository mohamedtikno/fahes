// عينة 1: كلمة سر ثابتة بصيغة شائعة (كانت بتتفوت قبل التعديل)
const dbPassword = "MySecretPass123";

function connect(db) {
  return db.connect({ user: "app", password: dbPassword });
}

module.exports = { connect };
