const argon2 = require('argon2');
const db = require('./db');

async function login(email, password) {
  const { rows } = await db.query('select id, password_hash from users where email = $1', [email]);
  if (!rows[0]) return null;
  return (await argon2.verify(rows[0].password_hash, password)) ? rows[0].id : null;
}

function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) return res.status(401).json({ error: 'login required' });
  next();
}

module.exports = { login, requireAuth };
