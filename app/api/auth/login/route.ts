import { NextResponse } from 'next/server'
import { eq } from 'drizzle-orm'
import { db, ensureSchema } from '@/lib/db'
import { users } from '@/lib/db/schema'
import { MIN_PASSWORD_LENGTH, createSession, hashPassword, jsonError, verifyPassword } from '@/lib/auth'

export async function POST(request: Request) {
  try {
    await ensureSchema()
    const body = await request.json().catch(() => ({}))
    const code = typeof body.code === 'string' ? body.code.trim() : ''
    const password = typeof body.password === 'string' ? body.password : ''
    const setup = body.setup === true

    if (!code || code.length > 32) return jsonError('برجاء إدخال الكود الوظيفي', 400)

    const [user] = await db.select().from(users).where(eq(users.empCode, code)).limit(1)
    if (!user) return jsonError('الكود الوظيفي غير صحيح أو غير مسجل في النظام', 401)

    const response = NextResponse.json({ user: { id: user.id, empCode: user.empCode, name: user.name, isAdmin: user.isAdmin } })
    await createSession(response, user.id)
    return response
      if (!user.passwordHash) {
      if (!setup || !password) {
        return NextResponse.json({ needsSetup: true, name: user.name })
      }
      if (password.length < MIN_PASSWORD_LENGTH || password.length > 128) {
        return jsonError(`كلمة المرور يجب أن تكون ${MIN_PASSWORD_LENGTH} أحرف على الأقل`, 400)
      }
      await db
        .update(users)
        .set({ passwordHash: await hashPassword(password), updatedAt: new Date() })
        .where(eq(users.id, user.id))
    } else {
      if (!password) return jsonError('برجاء إدخال كلمة المرور', 400)
      const valid = await verifyPassword(password, user.passwordHash)
      if (!valid) return jsonError('كلمة المرور غير صحيحة', 401)
    }

    const response = NextResponse.json({
      user: { code: user.empCode, name: user.name, isAdmin: user.isAdmin },
    })
    await createSession(response, user.id)
    return response
  } catch (err) {
    console.error('[treasury] login error:', err)
    return jsonError('تعذر الاتصال بقاعدة البيانات', 500)
  }
}
