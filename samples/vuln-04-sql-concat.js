// عينة 4: استعلام SQL مبني بجمع نصوص
function getUser(db, req, res) {
  const sql = "SELECT id, name FROM users WHERE id = " + req.query.id;
  return db.get(sql, res.json);
}

module.exports = { getUser };
