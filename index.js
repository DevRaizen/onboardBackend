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

app.post('/api/clients', save('clients', ['company', 'industry', 'contact', 'email', 'goals']))
app.post('/api/support', save('support_messages', ['email', 'message']))
app.listen(process.env.PORT || 4000, () => console.log('API running'))
