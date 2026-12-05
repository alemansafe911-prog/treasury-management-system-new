import { NextResponse } from 'next/server'
import { sql } from 'drizzle-orm'
import { db } from '@/lib/db'
import { settings } from '@/lib/db/schema'
import { jsonError, withUser } from '@/lib/auth'

const ALLOWED_KEYS = ['system_version', 'update_notes'] as const

export async function GET() {
  return withUser(async () => {
    const rows = await db.select({ key: settings.key, value: settings.value }).from(settings)
    const result: Record<string, string | null> = {}
    for (const row of rows) result[row.key] = row.value
    return NextResponse.json({ settings: result })
  })
}

export async function PUT(request: Request) {
  return withUser(
    async () => {
      const body = await request.json().catch(() => null)
      const updates = ALLOWED_KEYS.filter((k) => typeof body?.[k] === 'string' && body[k].trim())
      if (updates.length === 0) return jsonError('لا توجد بيانات للتحديث', 400)
      for (const key of updates) {
        await db
          .insert(settings)
          .values({ key, value: String(body[key]).trim().slice(0, 5000), updatedAt: new Date() })
          .onConflictDoUpdate({
            target: settings.key,
            set: { value: sql`excluded.value`, updatedAt: new Date() },
          })
      }
      return NextResponse.json({ ok: true })
    },
    { admin: true },
  )
}
