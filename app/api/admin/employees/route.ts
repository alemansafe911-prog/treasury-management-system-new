import { NextResponse } from 'next/server'
import { and, asc, eq, ne } from 'drizzle-orm'
import { db } from '@/lib/db'
import { sessions, users } from '@/lib/db/schema'
import { jsonError, withUser } from '@/lib/auth'

const CODE_PATTERN = /^[A-Za-z0-9_-]{1,32}$/

export async function GET() {
  return withUser(
    async () => {
      const rows = await db
        .select({
          code: users.empCode,
          name: users.name,
          isAdmin: users.isAdmin,
          passwordHash: users.passwordHash,
        })
        .from(users)
        .orderBy(asc(users.id))
      return NextResponse.json({
        employees: rows.map(({ passwordHash, ...rest }) => ({ ...rest, hasPassword: !!passwordHash })),
      })
    },
    { admin: true },
  )
}

/** Adds an employee, or renames an existing one. */
export async function POST(request: Request) {
  return withUser(
    async () => {
      const body = await request.json().catch(() => null)
      const code = typeof body?.code === 'string' ? body.code.trim() : ''
      const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 200) : ''
      if (!CODE_PATTERN.test(code) || !name) return jsonError('برجاء إدخال كود واسم صحيحين', 400)
      await db
        .insert(users)
        .values({ empCode: code, name })
        .onConflictDoUpdate({ target: users.empCode, set: { name, updatedAt: new Date() } })
      return NextResponse.json({ ok: true })
    },
    { admin: true },
  )
}

/** Resets an employee's password so they set a new one on next login. */
export async function PATCH(request: Request) {
  return withUser(
    async (admin) => {
      const body = await request.json().catch(() => null)
      const code = typeof body?.code === 'string' ? body.code.trim() : ''
      const [target] = await db.select({ id: users.id }).from(users).where(eq(users.empCode, code)).limit(1)
      if (!target) return jsonError('الموظف غير موجود', 404)
      await db.update(users).set({ passwordHash: null, updatedAt: new Date() }).where(eq(users.id, target.id))
      if (target.id !== admin.id) await db.delete(sessions).where(eq(sessions.userId, target.id))
      return NextResponse.json({ ok: true })
    },
    { admin: true },
  )
}

/** Removes the employee's login access. Their records stay in the database. */
export async function DELETE(request: Request) {
  return withUser(
    async (admin) => {
      const body = await request.json().catch(() => null)
      const code = typeof body?.code === 'string' ? body.code.trim() : ''
      if (code === admin.empCode) return jsonError('لا يمكن حذف حساب مدير النظام الحالي', 400)
      const deleted = await db
        .delete(users)
        .where(and(eq(users.empCode, code), ne(users.id, admin.id)))
        .returning({ id: users.id })
      if (deleted.length === 0) return jsonError('الموظف غير موجود', 404)
      await db.delete(sessions).where(eq(sessions.userId, deleted[0].id))
      return NextResponse.json({ ok: true })
    },
    { admin: true },
  )
}
