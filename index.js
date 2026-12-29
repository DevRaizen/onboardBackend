import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'
import express from 'express'
import pg from 'pg'

const db = new pg.Pool({ connectionString: process.env.DATABASE_URL })
const app = express()
app.use(express.json())

const derive = promisify(scrypt)
const sha = (v) => createHash('sha256').update(v).digest('hex')
const clean = (body, keys) => keys.map((k) => String(body?.[k] ?? '').trim())
const readToken = (req) => /(?:^|; )session=([a-f0-9]+)/.exec(req.get('cookie') ?? '')?.[1]

function setCookie(req, res, value, maxAge) {
  const secure = req.get('x-forwarded-proto')?.includes('https') ? '; Secure' : ''
  res.set('Set-Cookie', `session=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secure}`)
}

async function startSession(req, res, userId) {
  const token = randomBytes(32).toString('hex')
  await db.query(`INSERT INTO sessions VALUES ($1, $2, now() + interval '7 days')`, [sha(token), userId])
  setCookie(req, res, token, 604800)
  res.json({ ok: true })
}

async function currentUser(req) {
  const token = readToken(req)
  if (!token) return null
  const { rows } = await db.query(
    `SELECT u.id, u.email FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.expires_at > now()`, [sha(token)])
  return rows[0] ?? null
}

async function signedIn(req, res, next) {
  req.user = await currentUser(req)
  if (!req.user) return res.status(401).json({ error: 'Please sign in' })
  next()
}

app.post('/api/register', async (req, res) => {
  const [email] = clean(req.body, ['email'])
  const password = String(req.body?.password ?? '')
  if (!email.includes('@') || password.length < 8) {
    return res.status(400).json({ error: 'Use a valid email and at least 8 characters' })
  }
  const salt = randomBytes(16).toString('hex')
  const hash = (await derive(password, salt, 64)).toString('hex')
  const { rows } = await db.query(
    'INSERT INTO users (email, password_hash) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING RETURNING id',
    [email.toLowerCase(), `${salt}:${hash}`])
  if (!rows.length) return res.status(409).json({ error: 'That email is already registered' })
  await startSession(req, res, rows[0].id)
})

app.post('/api/login', async (req, res) => {
  const [email] = clean(req.body, ['email'])
  const { rows } = await db.query('SELECT * FROM users WHERE email = $1', [email.toLowerCase()])
  const [salt, hash] = rows[0]?.password_hash.split(':') ?? []
  const given = rows[0] && await derive(String(req.body?.password ?? ''), salt, 64)
  if (!given || !timingSafeEqual(given, Buffer.from(hash, 'hex'))) {
    return res.status(401).json({ error: 'Wrong email or password' })
  }
  await startSession(req, res, rows[0].id)
})

app.post('/api/logout', async (req, res) => {
  await db.query('DELETE FROM sessions WHERE token_hash = $1', [sha(readToken(req) ?? '')])
  setCookie(req, res, '', 0)
  res.json({ ok: true })
})

app.get('/api/me', signedIn, async (req, res) => {
  const { rows } = await db.query('SELECT company, industry, contact FROM clients WHERE user_id = $1', [req.user.id])
  res.json({ email: req.user.email, client: rows[0] ?? null })
})

app.get('/api/requests', signedIn, async (req, res) => {
  const { rows } = await db.query(
    `SELECT 'onboard' AS category, g.id, g.goal_info AS info, g.status, g.created_at
       FROM goals g JOIN clients c ON c.id = g.client_id WHERE c.user_id = $1
     UNION ALL
     SELECT 'customer', id, message, status, created_at FROM support_messages WHERE user_id = $1
     ORDER BY created_at DESC`, [req.user.id])
  res.json(rows)
})

app.post('/api/requests', signedIn, async (req, res) => {
  const values = clean(req.body, ['company', 'industry', 'contact', 'goals'])
  if (values.some((v) => !v)) return res.status(400).json({ error: 'All fields are required' })
  await db.query(
    `WITH c AS (
       INSERT INTO clients (user_id, company, industry, contact) VALUES ($1, $2, $3, $4)
       ON CONFLICT (user_id) DO UPDATE SET company = $2, industry = $3, contact = $4 RETURNING id
     ) INSERT INTO goals (client_id, goal_info) SELECT id, $5 FROM c`, [req.user.id, ...values])
  res.status(201).json({ ok: true })
})

app.post('/api/support', async (req, res) => {
  const values = clean(req.body, ['email', 'message'])
  if (values.some((v) => !v)) return res.status(400).json({ error: 'All fields are required' })
  const user = await currentUser(req)
  await db.query(
    `INSERT INTO support_messages (email, message, user_id, client_id)
     VALUES ($1, $2, $3, (SELECT id FROM clients WHERE user_id = $3))`, [...values, user?.id ?? null])
  res.status(201).json({ ok: true })
})

function adminOnly(req, res, next) {
  const given = Buffer.from(req.get('authorization') ?? '')
  const expected = Buffer.from(`Bearer ${process.env.ADMIN_KEY}`)
  const ok = process.env.ADMIN_KEY && given.length === expected.length && timingSafeEqual(given, expected)
  if (!ok) return res.status(401).json({ error: 'Not authorized' })
  next()
}

const list = (table) => async (req, res) => {
  const { rows } = await db.query(`SELECT * FROM ${table} ORDER BY created_at DESC`)
  res.set('Cache-Control', 'no-store').json(rows)
}

app.get('/api/admin/tickets', adminOnly, list('support_messages'))
app.get('/api/admin/clients', adminOnly, async (req, res) => {
  const { rows } = await db.query(
    `SELECT g.id, g.status, g.goal_info AS goals, g.created_at, c.company, c.industry, c.contact,
       COALESCE(u.email, c.email) AS email
     FROM goals g JOIN clients c ON c.id = g.client_id LEFT JOIN users u ON u.id = c.user_id
     ORDER BY g.created_at DESC`)
  res.set('Cache-Control', 'no-store').json(rows)
})

const setStatus = (table, allowed) => async (req, res) => {
  const id = Number(req.params.id)
  const status = req.body?.status
  if (!Number.isInteger(id) || !allowed.includes(status)) {
    return res.status(400).json({ error: 'Invalid entry or status' })
  }
  const { rows } = await db.query(`UPDATE ${table} SET status = $1 WHERE id = $2 RETURNING id, status`, [status, id])
  if (!rows.length) return res.status(404).json({ error: 'Entry not found' })
  res.json(rows[0])
}

app.patch('/api/admin/tickets/:id', adminOnly, setStatus('support_messages', ['open', 'in_progress', 'done']))
app.patch('/api/admin/clients/:id', adminOnly, setStatus('goals', ['pending', 'accepted', 'rejected', 'done']))
app.listen(process.env.PORT || 4000, () => console.log('API running'))
