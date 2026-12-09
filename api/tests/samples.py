"""Small sample apps used by the tests.

Fake keys are assembled at runtime so that no provider-format secret is ever
committed literally (and secret scanners on the repo stay quiet).
"""

import json

FAKE_STRIPE = "sk_" + "test_" + "51Habc123def456ghi789jklMNO"


def leaky_app() -> dict[str, str]:
    return {
        "package.json": json.dumps(
            {
                "name": "shop",
                "scripts": {"start": "node server.js"},
                "dependencies": {"express": "4.17.1", "lodash": "4.17.15"},
            }
        ),
        "server.js": (
            "const express = require('express'); const app = express(); const cors = require('cors');\n"
            "app.use(cors({origin: true, credentials: true}));\n"
            'const JWT_SECRET = "s3cr3t-dev-key-91f8a2";\n'
            "const db = require('./db');\n"
            "app.post('/api/login', async (req,res)=>{ const u = await db.query(\"SELECT * FROM users WHERE email = '\" + req.body.email + \"'\"); if (u.password == req.body.password) res.json({ok:true}) });\n"
            "app.get('/api/orders', async (req,res)=>{ res.json(await db.query('select * from orders')) });\n"
            "app.post('/api/orders', requireAuth, async (req,res)=>{ await db.query('insert into orders (user_id,total) values ($1,$2)', [req.user.id, 1]); res.sendStatus(201) });\n"
            "app.get('/api/products', async (req,res)=>{ res.json(await db.query('select * from products')) });\n"
            "app.delete('/api/products/:id', async (req,res)=>{ await db.query('delete from products where id=$1',[req.params.id]); res.sendStatus(204) });\n"
            "app.post('/webhooks/stripe', (req,res)=>{ markPaid(req.body); res.send('ok') });\n"
            "app.listen(3000, ()=>console.log('up'));\n"
        ),
        ".env": "DATABASE_URL=postgres://admin:hunter2pass@db.example.com:5432/shop\nSTRIPE_KEY="
        + FAKE_STRIPE
        + "\n",
        "src/components/Note.jsx": "export default function N(props){ return <div dangerouslySetInnerHTML={{__html: props.note}} /> }",
        "src/pages/Orders.jsx": "import { fmt } from '../lib/money'; export default function O(){ fetch('/api/orders'); return null }",
        "src/pages/Checkout.jsx": "import { fmt } from '../lib/money'; export default function C(){ fetch('/api/orders', {method:'POST'}); fetch('/api/products'); return null }",
        "src/lib/money.js": "export const fmt = x => x",
        "src/App.jsx": "import O from './pages/Orders'; import C from './pages/Checkout';\n<Route path='/orders' element={<O/>}/>\n<Route path='/checkout' element={<C/>}/>\n",
        "supabase/migrations/001.sql": (
            "create table orders(id serial primary key, user_id uuid, total int);\n"
            "create table products(id serial primary key, name text);\n"
            "create table profiles(id uuid primary key);\n"
            "alter table profiles enable row level security;\n"
            "create policy p on profiles for select using (true);\n"
        ),
    }


def clean_app() -> dict[str, str]:
    return {
        "package.json": json.dumps(
            {
                "name": "notes",
                "scripts": {
                    "build": "vite build",
                    "start": "node server.js",
                    "test": "vitest",
                    "lint": "eslint .",
                },
                "engines": {"node": ">=20"},
                "dependencies": {"express": "4.21.2", "helmet": "8.0.0"},
                "devDependencies": {"typescript": "5.9.3", "eslint": "9.0.0", "vitest": "3.0.0"},
            }
        ),
        "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {}}),
        "tsconfig.json": json.dumps({"compilerOptions": {"strict": True}}),
        ".env.example": "DATABASE_URL=\nSESSION_SECRET=\n",
        ".gitignore": "node_modules\n.env\n",
        "Dockerfile": 'FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nRUN npm ci\nUSER node\nCMD ["node", "server.js"]\n',
        "README.md": "# Notes\n",
        ".github/workflows/ci.yml": "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm test\n",
        "server.js": (
            "const express = require('express'); const helmet = require('helmet');\n"
            "const app = express(); app.use(helmet());\n"
            "const secret = process.env.SESSION_SECRET;\n"
            "app.get('/healthz', (req,res)=>res.send('ok'));\n"
            "app.get('/api/notes', requireAuth, async (req,res)=>{ try { res.json(await db.query('select * from notes where owner=$1',[req.user.id])) } catch (e) { next(e) } });\n"
            "app.listen(process.env.PORT || 3000);\n"
        ),
        "server.test.js": "test('ok', () => expect(1).toBe(1));\n",
    }
