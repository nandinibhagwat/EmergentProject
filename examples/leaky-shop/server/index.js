const express = require('express');
const cors = require('cors');
const db = require('./db');
const { requireAuth, sign } = require('./auth');

const app = express();
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

app.post('/api/login', async (req, res) => {
  const result = await db.query("SELECT * FROM users WHERE email = '" + req.body.email + "'");
  const user = result.rows[0];
  if (user && user.password == req.body.password) {
    return res.json({ token: sign(user) });
  }
  res.status(401).json({ error: 'bad login' });
});

app.get('/api/products', async (req, res) => {
  const { rows } = await db.query('select * from products');
  res.json(rows);
});

app.delete('/api/products/:id', async (req, res) => {
  await db.query('delete from products where id = $1', [req.params.id]);
  res.sendStatus(204);
});

app.get('/api/orders', async (req, res) => {
  const { rows } = await db.query('select * from orders');
  res.json(rows);
});

app.post('/api/orders', requireAuth, async (req, res) => {
  const { rows } = await db.query(
    'insert into orders (user_id, product_id, total) values ($1, $2, $3) returning *',
    [req.user.id, req.body.product_id, req.body.total]
  );
  res.status(201).json(rows[0]);
});

app.get('/api/orders/:id', requireAuth, async (req, res) => {
  const { rows } = await db.query('select * from orders where id = $1', [req.params.id]);
  res.json(rows[0]);
});

app.get('/api/admin/users', async (req, res) => {
  const { rows } = await db.query('select id, email, role from users');
  res.json(rows);
});

app.post('/webhooks/payments', async (req, res) => {
  await db.query("update orders set paid = true where id = $1", [req.body.order_id]);
  res.send('ok');
});

app.listen(3000, () => console.log('listening on 3000'));
