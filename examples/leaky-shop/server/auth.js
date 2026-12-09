const jwt = require('jsonwebtoken');
const JWT_SECRET = "s3cr3t-shop-signing-key-2024";

function requireAuth(req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization.split(' ')[1], JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).end();
  }
}

function sign(user) {
  return jwt.sign({ id: user.id, role: user.role }, JWT_SECRET);
}

module.exports = { requireAuth, sign };
