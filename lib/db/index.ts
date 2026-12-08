import { drizzle } from 'drizzle-orm/node-postgres'
import { Pool } from 'pg'
import * as schema from './schema'
import { DEFAULT_EMPLOYEES, ADMIN_EMP_CODE } from './seed'

const globalForDb = globalThis as unknown as {
  treasuryPool?: Pool
  treasurySchemaReady?: Promise<void>
}

export const pool =
  globalForDb.treasuryPool ??
  new Pool({ connectionString: process.env.DATABASE_URL, max: 5 })
globalForDb.treasuryPool = pool

export const db = drizzle(pool, { schema })

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS treasury_users (
    id SERIAL PRIMARY KEY,
    emp_code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT,
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS treasury_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,`ALTER TABLE treasury_sessions ADD COLUMN IF NOT EXISTS is_read_only BOOLEAN NOT NULL DEFAULT FALSE`,
  `ALTER TABLE treasury_sessions ADD COLUMN IF NOT EXISTS last_active_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`,
  `CREATE TABLE IF NOT EXISTS treasury_records (
    id BIGSERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL,
    serial TEXT NOT NULL,
    record_type TEXT,
    record_timestamp BIGINT NOT NULL DEFAULT 0,
    data JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, serial)
  )`,
  `CREATE TABLE IF NOT EXISTS treasury_user_state (
    user_id INTEGER NOT NULL,
    key TEXT NOT NULL,
    value TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, key)
  )`,
  `CREATE TABLE IF NOT EXISTS treasury_settings (
    key TEXT PRIMARY KEY,
    value TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE INDEX IF NOT EXISTS treasury_records_user_ts_idx ON treasury_records (user_id, record_timestamp DESC)`,
  `CREATE INDEX IF NOT EXISTS treasury_sessions_user_idx ON treasury_sessions (user_id)`,
]

async function migrateAndSeed() {
  for (const statement of SCHEMA_STATEMENTS) {
    await pool.query(statement)
  }
  const rows = Object.entries(DEFAULT_EMPLOYEES).map(([empCode, name]) => ({
    empCode,
    name,
    isAdmin: empCode === ADMIN_EMP_CODE,
  }))
  await db.insert(schema.users).values(rows).onConflictDoNothing({ target: schema.users.empCode })
}

/** Creates tables and seeds default employees once per server instance. */
export function ensureSchema() {
  if (!globalForDb.treasurySchemaReady) {
    globalForDb.treasurySchemaReady = migrateAndSeed().catch((err) => {
      globalForDb.treasurySchemaReady = undefined
      throw err
    })
  }
  return globalForDb.treasurySchemaReady
}
