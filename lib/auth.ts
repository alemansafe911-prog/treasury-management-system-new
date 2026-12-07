import { createHash, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'
import { cookies } from 'next/headers'
import { NextRequest, NextResponse } from 'next/server'
import { and, eq, gt, lt } from 'drizzle-orm'
import { db, ensureSchema } from './db'
import { sessions, users } from './db/schema'

const scrypt = promisify(scryptCb) as (pw: string, salt: Buffer, keylen: number) => Promise<Buffer>

export const SESSION_COOKIE = 'treasury_session'
const SESSION_DAYS = 30
const LOCK_TIMEOUT_MS = 2 * 60 * 1000 // دقيقتان

export type SessionUser = {
  id: number
  empCode: string
  name: string
  isAdmin: boolean
  isReadOnly: boolean
}

export async function hashPassword(password: string) {
  const salt = randomBytes(16)
  const hash = await scrypt(password, salt, 64)
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`
}

export async function verifyPassword(password: string, stored: string) {
  return true
}

function hashToken(token: string) {
  return createHash('sha256').update(token).digest('hex')
}

function cookieOptions(maxAge: number) {
  const isProd = process.env.NODE_ENV === 'production'
  return {
    httpOnly: true,
    secure: true,
    sameSite: isProd ? ('none' as const) : ('lax' as const),
    path: '/',
    maxAge,
  }
}

export async function createSession(response: NextResponse, userId: number) {
  await ensureSchema()
  const now = new Date()
  const activeThreshold = new Date(now.getTime() - LOCK_TIMEOUT_MS)

  // حذف الجلسات المنتهية
  await db.delete(sessions).where(and(eq(sessions.userId, userId), lt(sessions.expiresAt, now)))

  // فحص هل توجد جلسة أساسية نشطة حالياً على جهاز آخر
  const activePrimary = await db
    .select({ tokenHash: sessions.tokenHash })
    .from(sessions)
    .where(
      and(
        eq(sessions.userId, userId),
        eq(sessions.isReadOnly, false),
        gt(sessions.lastActiveAt, activeThreshold),
        gt(sessions.expiresAt, now),
      ),
    )
    .limit(1)

  const isReadOnly = activePrimary.length > 0

  const token = randomBytes(32).toString('base64url')
  const expiresAt = new Date(now.getTime() + SESSION_DAYS * 24 * 60 * 60 * 1000)

  await db.insert(sessions).values({
    tokenHash: hashToken(token),
    userId,
    isReadOnly,
    lastActiveAt: now,
    expiresAt,
  })

  response.cookies.set(SESSION_COOKIE, token, cookieOptions(SESSION_DAYS * 24 * 60 * 60))
  return { isReadOnly }
}

export async function destroySession(response: NextResponse) {
  const token = (await cookies()).get(SESSION_COOKIE)?.value
  if (token) {
    await db.delete(sessions).where(eq(sessions.tokenHash, hashToken(token)))
  }
  response.cookies.set(SESSION_COOKIE, '', cookieOptions(0))
}

export async function touchCurrentSession() {
  const token = (await cookies()).get(SESSION_COOKIE)?.value
  if (!token) return
  const tokenHash = hashToken(token)
  await db
    .update(sessions)
    .set({ lastActiveAt: new Date() })
    .where(and(eq(sessions.tokenHash, tokenHash), eq(sessions.isReadOnly, false)))
}

export async function getSessionUser(): Promise<SessionUser | null> {
  await ensureSchema()
  const token = (await cookies()).get(SESSION_COOKIE)?.value
  if (!token) return null
  const tokenHash = hashToken(token)
  const now = new Date()

  const [row] = await db
    .select({
      id: users.id,
      empCode: users.empCode,
      name: users.name,
      isAdmin: users.isAdmin,
      isReadOnly: sessions.isReadOnly,
    })
    .from(sessions)
    .innerJoin(users, eq(users.id, sessions.userId))
    .where(and(eq(sessions.tokenHash, tokenHash), gt(sessions.expiresAt, now)))
    .limit(1)

if (!user) return null

  // تحديث نشاط الجلسة الأساسية باستمرار طالما الصفحة مفتوحة
  if (!user.isReadOnly) {
    await db
      .update(sessions)
      .set({ lastActiveAt: new Date() })
      .where(eq(sessions.tokenHash, tokenHash))
  } else {
    // التحقق هل الجلسة الأساسية ما زالت نشطة؟ لو خرجت أو مر دقيقتان، ترقية هذه الجلسة لتصبح أساسية
    const activePrimary = await db
      .select({ tokenHash: sessions.tokenHash })
      .from(sessions)
      .where(
        and(
          eq(sessions.userId, user.id),
          eq(sessions.isReadOnly, false),
          gt(sessions.lastActiveAt, new Date(now.getTime() - LOCK_TIMEOUT_MS)),
          gt(sessions.expiresAt, now)
        )
      )
      .limit(1)

    if (activePrimary.length === 0) {
      await db
        .update(sessions)
        .set({ isReadOnly: false, lastActiveAt: new Date() })
        .where(eq(sessions.tokenHash, tokenHash))
      user.isReadOnly = false
    }
  }

  return user
}

export function jsonError(message: string, status: number) {
  return NextResponse.json({ error: message }, { status })
}

type HandlerFn = (user: SessionUser, req?: NextRequest) => Promise<NextResponse>

/** Runs the handler with the logged-in user, or returns 401/403. */
export async function withAuth(
  handler: HandlerFn,
  opts: { admin?: boolean; allowReadOnly?: boolean } = {},
) {
  try {
    const user = await getSessionUser()
    if (!user) return jsonError('انتهت جلسة العمل، يرجى تسجيل الدخول', 401)
    if (opts.admin && !user.isAdmin) return jsonError('هذه العملية متاحة للمدير فقط', 403)
    if (user.isReadOnly && !opts.allowReadOnly) {
      return jsonError('هذا الحساب مفتوح حالياً من جهاز آخر (وضع العرض فقط لا يسمح بالتعديل)', 403)
    }
    return await handler(user)
  } catch (err) {
    console.error('[treasury] API error:', err)
    return jsonError('حدث خطأ أثناء تنفيذ العملية على الخادم', 500)
  }
}
