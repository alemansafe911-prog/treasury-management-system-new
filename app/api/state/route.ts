import { NextResponse } from 'next/server'
import { and, eq, sql } from 'drizzle-orm'
import { db } from '@/lib/db'
import { userState } from '@/lib/db/schema'
import { jsonError, withAuth } from '@/lib/auth'

const KEY_PATTERN = /^[A-Za-z0-9_.-]{1,100}$/
const MAX_VALUE_BYTES = 2_000_000

export async function GET() {
   return withAuth(async (user) => {
    const rows = await db
      .select({ key: userState.key, value: userState.value })
      .from(userState)
      .where(eq(userState.userId, user.id))
    const state: Record<string, string | null> = {}
    for (const row of rows) state[row.key] = row.value
    return NextResponse.json({ state })
  }, { allowReadOnly: true })
}
/** Body: { items: { [key]: string | null } } — null deletes the key. */
export async function PUT(request: Request) {
    return withAuth(async (user) => {
    const body = await request.json().catch(() => null)
    const items = body?.items
    if (!items || typeof items !== 'object' || Array.isArray(items)) {
      return jsonError('بيانات غير صالحة', 400)
    }
    const entries = Object.entries(items as Record<string, unknown>)
    if (entries.length === 0 || entries.length > 50) return jsonError('بيانات غير صالحة', 400)

    for (const [key, value] of entries) {
      if (!KEY_PATTERN.test(key)) return jsonError('مفتاح غير صالح', 400)
      if (value === null) {
        await db.delete(userState).where(and(eq(userState.userId, user.id), eq(userState.key, key)))
        continue
      }
      const text = String(value)
      if (text.length > MAX_VALUE_BYTES) return jsonError('حجم البيانات كبير جداً', 413)
      await db
        .insert(userState)
        .values({ userId: user.id, key, value: text, updatedAt: new Date() })
        .onConflictDoUpdate({
          target: [userState.userId, userState.key],
          set: { value: sql`excluded.value`, updatedAt: new Date() },
        })
    }
    return NextResponse.json({ ok: true })
  })
}
