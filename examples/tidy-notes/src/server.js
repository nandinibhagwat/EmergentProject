const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const session = require('./session');
const db = require('./db');
const { login, requireAuth } = require('./auth');

const app = express();
app.use(helmet());
app.use(express.json({ limit: '100kb' }));
app.use(session);

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10 });

app.get('/healthz', (req, res) => res.send('ok'));

app.post('/api/login', loginLimiter, async (req, res, next) => {
  try {
    const userId = await login(req.body.email, req.body.password);
    if (!userId) return res.status(401).json({ error: 'invalid credentials' });
    req.session.userId = userId;
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.get('/api/notes', requireAuth, async (req, res, next) => {
  try {
    const { rows } = await db.query('select id, title, body from notes where owner_id = $1', [req.session.userId]);
    res.json(rows);
  } catch (err) {
    next(err);
  }
});

app.post('/api/notes', requireAuth, async (req, res, next) => {
  try {
    const { rows } = await db.query(
      'insert into notes (owner_id, title, body) values ($1, $2, $3) returning id',
      [req.session.userId, String(req.body.title).slice(0, 200), String(req.body.body).slice(0, 10000)]
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    next(err);
  }
});

app.use((err, req, res, next) => {
  console.error(err.message);
  res.status(500).json({ error: 'internal error' });
});

app.listen(process.env.PORT || 3000);
