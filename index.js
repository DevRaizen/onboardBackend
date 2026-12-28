import { timingSafeEqual } from 'node:crypto'
import express from 'express'
import pg from 'pg'

const db = new pg.Pool({ connectionString: process.env.DATABASE_URL })
const app = express()
app.use(express.json())

function save(table, columns) {
  return async (req, res) => {
    const values = columns.map((c) => String(req.body?.[c] ?? '').trim())
    if (values.some((v) => !v)) return res.status(400).json({ error: 'All fields are required' })
    const marks = columns.map((_, i) => `$${i + 1}`)
    const { rows } = await db.query(
      `INSERT INTO ${table} (${columns}) VALUES (${marks}) RETURNING id`, values)
    res.status(201).json(rows[0])
  }
}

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

app.post('/api/clients', save('clients', ['company', 'industry', 'contact', 'email', 'goals']))
app.post('/api/support', save('support_messages', ['email', 'message']))
app.get('/api/admin/clients', adminOnly, list('clients'))
app.get('/api/admin/tickets', adminOnly, list('support_messages'))
const setStatus = (table) => async (req, res) => {
  const id = Number(req.params.id)
  const status = req.body?.status
  if (!Number.isInteger(id) || !['open', 'in_progress', 'done'].includes(status)) {
    return res.status(400).json({ error: 'Invalid entry or status' })
  }
  const { rows } = await db.query(
    `UPDATE ${table} SET status = $1 WHERE id = $2 RETURNING *`, [status, id])
  if (!rows.length) return res.status(404).json({ error: 'Entry not found' })
  res.json(rows[0])
}

app.patch('/api/admin/tickets/:id', adminOnly, setStatus('support_messages'))
app.patch('/api/admin/clients/:id', adminOnly, setStatus('clients'))
app.listen(process.env.PORT || 4000, () => console.log('API running'))