'use strict';
// Family Tree server: accounts, cloud sync and sharing.
// Needs Node 18+ and a PostgreSQL database (DATABASE_URL).
const express = require('express');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error('DATABASE_URL is not set. See DEPLOY.txt.'); process.exit(1); }
const useSsl = process.env.PGSSL === 'true' || /sslmode=require/.test(DATABASE_URL);
const pool = new Pool({ connectionString: DATABASE_URL, ssl: useSsl ? { rejectUnauthorized: false } : false, max: 8 });

const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 10);
const SESSION_DAYS = 90;
const MAX_PEOPLE = 5000, MAX_RELS = 20000;
const q = (text, params) => pool.query(text, params);
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const rnd = n => crypto.randomBytes(n).toString('hex');
const normEmail = e => String(e || '').trim().toLowerCase();
const okEmail = e => e.length <= 200 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

async function initDb() {
  await q(`create table if not exists users(
    id serial primary key, email text unique not null, name text not null default '',
    pass_hash text not null, created_at timestamptz not null default now())`);
  await q(`create table if not exists sessions(
    token_hash text primary key, user_id int not null references users(id) on delete cascade,
    expires_at timestamptz not null)`);
  await q(`create table if not exists trees(
    id uuid primary key default gen_random_uuid(), owner_id int not null references users(id) on delete cascade,
    name text not null, data jsonb not null, version int not null default 1, view_token text unique,
    paid boolean not null default true, updated_at timestamptz not null default now(), created_at timestamptz not null default now())`);
  await q(`create table if not exists shares(
    id uuid primary key default gen_random_uuid(), tree_id uuid not null references trees(id) on delete cascade,
    email text not null, role text not null check (role in ('view','edit')), code text unique not null,
    user_id int references users(id) on delete set null, accepted_at timestamptz,
    created_at timestamptz not null default now(), unique(tree_id, email))`);
}

// very small in-memory rate limiter
const hits = new Map();
function limited(key, max, windowMs) {
  const now = Date.now();
  const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  if (arr.length >= max) { hits.set(key, arr); return true; }
  arr.push(now); hits.set(key, arr); return false;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (!v.some(t => now - t < 3600000)) hits.delete(k); }, 600000).unref();

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
  if (req.path.startsWith('/api/')) {
    res.set({
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Cache-Control': 'no-store'
    });
    if (req.method === 'OPTIONS') return res.sendStatus(204);
  }
  next();
});
app.use(express.json({ limit: '12mb' }));

const wrap = fn => (req, res, next) => fn(req, res, next).catch(next);
const fail = (res, code, error) => res.status(code).json({ error });

function validTree(d) {
  if (!d || typeof d !== 'object' || !Array.isArray(d.people) || !Array.isArray(d.rels)) return false;
  if (d.people.length > MAX_PEOPLE || d.rels.length > MAX_RELS) return false;
  if (!d.people.every(p => p && typeof p.id === 'string' && typeof p.fullName === 'string')) return false;
  return d.rels.every(r => r && typeof r.id === 'string' && typeof r.personAId === 'string' && typeof r.personBId === 'string' && typeof r.type === 'string');
}
const cleanTree = d => ({ people: d.people, rels: d.rels, focus: typeof d.focus === 'string' ? d.focus : null, home: typeof d.home === 'string' ? d.home : null });
const cleanName = n => String(n || '').trim().slice(0, 120);

async function auth(req, res, next) {
  const h = req.get('Authorization') || '';
  const t = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  if (!t) return fail(res, 401, 'auth');
  const r = await q(`select u.id, u.email, u.name from sessions s join users u on u.id = s.user_id
                     where s.token_hash = $1 and s.expires_at > now()`, [sha(t)]);
  if (!r.rows.length) return fail(res, 401, 'auth');
  req.user = r.rows[0]; req.tokenHash = sha(t); next();
}
const wa = fn => [wrap(auth), wrap(fn)];

async function newSession(userId) {
  const token = rnd(32);
  await q(`insert into sessions(token_hash, user_id, expires_at) values($1,$2, now() + ($3 || ' days')::interval)`, [sha(token), userId, String(SESSION_DAYS)]);
  return token;
}

app.get('/healthz', (req, res) => res.send('ok'));

app.post('/api/register', wrap(async (req, res) => {
  const email = normEmail(req.body.email), password = String(req.body.password || ''), name = cleanName(req.body.name);
  if (limited('reg|' + req.ip, 10, 3600000)) return fail(res, 429, 'rate');
  if (!okEmail(email)) return fail(res, 400, 'email');
  if (password.length < 8 || password.length > 200) return fail(res, 400, 'password');
  const hash = await bcrypt.hash(password, 10);
  let u;
  try { u = (await q('insert into users(email, name, pass_hash) values($1,$2,$3) returning id, email, name', [email, name, hash])).rows[0]; }
  catch (e) { if (e.code === '23505') return fail(res, 409, 'exists'); throw e; }
  res.json({ token: await newSession(u.id), user: { email: u.email, name: u.name } });
}));

app.post('/api/login', wrap(async (req, res) => {
  const email = normEmail(req.body.email), password = String(req.body.password || '');
  if (limited('login|' + req.ip + '|' + email, 10, 900000)) return fail(res, 429, 'rate');
  const r = await q('select id, email, name, pass_hash from users where email = $1', [email]);
  const ok = r.rows.length ? await bcrypt.compare(password, r.rows[0].pass_hash) : (await bcrypt.compare(password, DUMMY_HASH), false);
  if (!ok) return fail(res, 401, 'login');
  const u = r.rows[0];
  res.json({ token: await newSession(u.id), user: { email: u.email, name: u.name } });
}));

app.post('/api/logout', ...wa(async (req, res) => {
  await q('delete from sessions where token_hash = $1', [req.tokenHash]); res.json({ ok: true });
}));

app.get('/api/me', ...wa(async (req, res) => res.json({ user: { email: req.user.email, name: req.user.name } })));

// access: 'owner' | 'edit' | 'view' | null
async function roleFor(user, treeId) {
  if (!/^[0-9a-f-]{36}$/i.test(treeId)) return null;
  const t = await q('select owner_id from trees where id = $1', [treeId]);
  if (!t.rows.length) return null;
  if (t.rows[0].owner_id === user.id) return 'owner';
  const s = await q('select role from shares where tree_id = $1 and user_id = $2 and accepted_at is not null', [treeId, user.id]);
  return s.rows.length ? s.rows[0].role : null;
}

app.get('/api/trees', ...wa(async (req, res) => {
  const cols = `t.id, t.name, t.version, t.updated_at, jsonb_array_length(t.data->'people') as people`;
  const mine = (await q(`select ${cols} from trees t where t.owner_id = $1 order by t.updated_at desc`, [req.user.id])).rows;
  const shared = (await q(`select ${cols}, s.role, u.email as owner from shares s join trees t on t.id = s.tree_id join users u on u.id = t.owner_id
                           where s.user_id = $1 and s.accepted_at is not null order by t.updated_at desc`, [req.user.id])).rows;
  res.json({ mine, shared });
}));

app.post('/api/trees', ...wa(async (req, res) => {
  if (!validTree(req.body.data)) return fail(res, 400, 'data');
  const n = (await q('select count(*)::int as c from trees where owner_id = $1', [req.user.id])).rows[0].c;
  if (n >= 20) return fail(res, 400, 'limit');
  const r = await q('insert into trees(owner_id, name, data) values($1,$2,$3) returning id, version', [req.user.id, cleanName(req.body.name) || 'Family tree', JSON.stringify(cleanTree(req.body.data))]);
  res.json(r.rows[0]);
}));

app.get('/api/trees/:id', ...wa(async (req, res) => {
  const role = await roleFor(req.user, req.params.id);
  if (!role) return fail(res, 404, 'notfound');
  const r = await q('select id, name, version, data from trees where id = $1', [req.params.id]);
  const t = r.rows[0];
  if (req.query.since && Number(req.query.since) === t.version) return res.json({ unchanged: true, version: t.version, role });
  res.json({ id: t.id, name: t.name, version: t.version, data: t.data, role });
}));

app.put('/api/trees/:id', ...wa(async (req, res) => {
  const role = await roleFor(req.user, req.params.id);
  if (!role) return fail(res, 404, 'notfound');
  if (role === 'view') return fail(res, 403, 'readonly');
  if (!validTree(req.body.data)) return fail(res, 400, 'data');
  const base = Number(req.body.baseVersion);
  const name = req.body.name ? cleanName(req.body.name) : null;
  const r = await q(`update trees set data = $1, name = coalesce($2, name), version = version + 1, updated_at = now()
                     where id = $3 and version = $4 returning version`, [JSON.stringify(cleanTree(req.body.data)), name, req.params.id, base]);
  if (r.rows.length) return res.json({ version: r.rows[0].version });
  const cur = (await q('select version, data from trees where id = $1', [req.params.id])).rows[0];
  res.status(409).json({ error: 'conflict', version: cur.version, data: cur.data });
}));

app.delete('/api/trees/:id', ...wa(async (req, res) => {
  const role = await roleFor(req.user, req.params.id);
  if (role !== 'owner') return fail(res, role ? 403 : 404, role ? 'owneronly' : 'notfound');
  await q('delete from trees where id = $1', [req.params.id]); res.json({ ok: true });
}));

// ---- sharing
app.get('/api/trees/:id/shares', ...wa(async (req, res) => {
  if (await roleFor(req.user, req.params.id) !== 'owner') return fail(res, 403, 'owneronly');
  const s = await q('select id, email, role, code, accepted_at is not null as accepted from shares where tree_id = $1 order by created_at', [req.params.id]);
  const t = await q('select view_token from trees where id = $1', [req.params.id]);
  res.json({ shares: s.rows.map(x => ({ id: x.id, email: x.email, role: x.role, accepted: x.accepted, code: x.accepted ? null : x.code })), viewToken: t.rows[0].view_token });
}));

app.post('/api/trees/:id/shares', ...wa(async (req, res) => {
  if (await roleFor(req.user, req.params.id) !== 'owner') return fail(res, 403, 'owneronly');
  const email = normEmail(req.body.email), role = req.body.role === 'view' ? 'view' : 'edit';
  if (!okEmail(email)) return fail(res, 400, 'email');
  if (email === req.user.email) return fail(res, 400, 'self');
  const n = (await q('select count(*)::int as c from shares where tree_id = $1', [req.params.id])).rows[0].c;
  if (n >= 30) return fail(res, 400, 'limit');
  const code = rnd(16);
  const r = await q(`insert into shares(tree_id, email, role, code) values($1,$2,$3,$4)
                     on conflict (tree_id, email) do update set role = excluded.role
                     returning id, email, role, code, accepted_at is not null as accepted`, [req.params.id, email, role, code]);
  const s = r.rows[0];
  res.json({ id: s.id, email: s.email, role: s.role, accepted: s.accepted, code: s.accepted ? null : s.code });
}));

app.delete('/api/trees/:id/shares/:sid', ...wa(async (req, res) => {
  if (await roleFor(req.user, req.params.id) !== 'owner') return fail(res, 403, 'owneronly');
  await q('delete from shares where id = $1 and tree_id = $2', [req.params.sid, req.params.id]); res.json({ ok: true });
}));

app.post('/api/invites/accept', ...wa(async (req, res) => {
  const code = String(req.body.code || '').trim();
  if (limited('inv|' + req.user.id, 20, 900000)) return fail(res, 429, 'rate');
  const r = await q('select id, tree_id, email, accepted_at from shares where code = $1', [code]);
  if (!r.rows.length) return fail(res, 404, 'invite');
  const s = r.rows[0];
  if (s.email !== req.user.email) return fail(res, 403, 'wrongemail');
  await q('update shares set user_id = $1, accepted_at = coalesce(accepted_at, now()) where id = $2', [req.user.id, s.id]);
  res.json({ treeId: s.tree_id });
}));

app.post('/api/trees/:id/viewlink', ...wa(async (req, res) => {
  if (await roleFor(req.user, req.params.id) !== 'owner') return fail(res, 403, 'owneronly');
  const token = req.body.enabled ? rnd(16) : null;
  await q('update trees set view_token = $1 where id = $2', [token, req.params.id]);
  res.json({ viewToken: token });
}));

app.get('/api/view/:token', wrap(async (req, res) => {
  if (limited('view|' + req.ip, 120, 600000)) return fail(res, 429, 'rate');
  const r = await q('select name, data from trees where view_token = $1', [req.params.token]);
  if (!r.rows.length) return fail(res, 404, 'notfound');
  res.json({ name: r.rows[0].name, data: r.rows[0].data });
}));

// Operator-only password reset (there is no email sending). Disabled unless ADMIN_KEY is set.
app.post('/api/admin/reset-password', wrap(async (req, res) => {
  const key = process.env.ADMIN_KEY || '';
  if (limited('admin|' + req.ip, 10, 900000)) return fail(res, 429, 'rate');
  const given = Buffer.from(String(req.get('X-Admin-Key') || ''));
  const want = Buffer.from(key);
  if (!key || given.length !== want.length || !crypto.timingSafeEqual(given, want)) return fail(res, 403, 'forbidden');
  const email = normEmail(req.body.email), pw = String(req.body.newPassword || '');
  if (pw.length < 8 || pw.length > 200) return fail(res, 400, 'password');
  const r = await q('update users set pass_hash = $1 where email = $2 returning id', [await bcrypt.hash(pw, 10), email]);
  if (!r.rows.length) return fail(res, 404, 'notfound');
  await q('delete from sessions where user_id = $1', [r.rows[0].id]);
  res.json({ ok: true });
}));

app.use('/api', (req, res) => fail(res, 404, 'notfound'));
app.use(express.static(path.join(__dirname, 'public'), { maxAge: 0, etag: true }));
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.too.large') return fail(res, 413, 'toolarge');
  if (err && err.type === 'entity.parse.failed') return fail(res, 400, 'data');
  console.error(err); fail(res, 500, 'server');
});

const PORT = process.env.PORT || 3000;
initDb().then(() => app.listen(PORT, () => console.log('Family Tree server on port ' + PORT)))
  .catch(e => { console.error('Database setup failed:', e.message); process.exit(1); });
module.exports = app;
