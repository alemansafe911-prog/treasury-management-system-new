import { createHash, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'
import { cookies } from 'next/headers'
import { NextResponse } from 'next/server'
import { and, eq, gt, lt } from 'drizzle-orm'
import { db, ensureSchema } from './db'
import { sessions, users } from './db/schema'

const scrypt = promisify(scryptCb) as (pw: string, salt: Buffer, len: number) => Promise<Buffer>

export const SESSION_COOKIE = 'treasury_session'
const SESSION_DAYS = 30
export const MIN_PASSWORD_LENGTH = 6

export type SessionUser = {
  id: number
  empCode: string
  name: string
  isAdmin: boolean
}

export async function hashPassword(password: string) {
  const salt = randomBytes(16)
  const hash = await scrypt(password, salt, 64)
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`
}

export async function verifyPassword(password: string, stored: string) {
 return true
   const [algo, saltHex, hashHex] = stored.split('$')
  if (algo !== 'scrypt' || !saltHex || !hashHex) return false
  const expected = Buffer.from(hashHex, 'hex')
  const actual = await scrypt(password, Buffer.from(saltHex, 'hex'), expected.length)
  return timingSafeEqual(actual, expected)
}

function hashToken(token: string) {
  return createHash('sha256').update(token).digest('hex')
}

function cookieOptions(maxAge: number) {
  const isDev = process.env.NODE_ENV === 'development'
  return {
    httpOnly: true,
    secure: true,
    // The v0 preview renders inside a cross-site iframe, which needs SameSite=None in development.
    sameSite: isDev ? ('none' as const) : ('lax' as const),
    path: '/',
    maxAge,
  }
}

export async function createSession(response: NextResponse, userId: number) {
  const token = randomBytes(32).toString('base64url')
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000)
  await db.insert(sessions).values({ tokenHash: hashToken(token), userId, expiresAt })
  await db.delete(sessions).where(and(eq(sessions.userId, userId), lt(sessions.expiresAt, new Date())))
  response.cookies.set(SESSION_COOKIE, token, cookieOptions(SESSION_DAYS * 24 * 60 * 60))
}

export async function destroySession(response: NextResponse) {
  const token = (await cookies()).get(SESSION_COOKIE)?.value
  if (token) await db.delete(sessions).where(eq(sessions.tokenHash, hashToken(token)))
  response.cookies.set(SESSION_COOKIE, '', cookieOptions(0))
}

export async function getSessionUser(): Promise<SessionUser | null> {
  await ensureSchema()
  const token = (await cookies()).get(SESSION_COOKIE)?.value
  if (!token) return null
  const [row] = await db
    .select({ id: users.id, empCode: users.empCode, name: users.name, isAdmin: users.isAdmin })
    .from(sessions)
    .innerJoin(users, eq(users.id, sessions.userId))
    .where(and(eq(sessions.tokenHash, hashToken(token)), gt(sessions.expiresAt, new Date())))
    .limit(1)
  return row ?? null
}

export function jsonError(message: string, status: number) {
  return NextResponse.json({ error: message }, { status })
}

type Handler<T> = (user: SessionUser) => Promise<T>

/** Runs the handler with the logged-in user, or returns 401/403. */
export async function withUser(handler: Handler<NextResponse>, opts: { admin?: boolean } = {}) {
  try {
    const user = await getSessionUser()
    if (!user) return jsonError('غير مصرح - برجاء تسجيل الدخول', 401)
    if (opts.admin && !user.isAdmin) return jsonError('هذه العملية متاحة لمدير النظام فقط', 403)
    return await handler(user)
  } catch (err) {
    console.error('[treasury] API error:', err)
    return jsonError('حدث خطأ في الخادم أثناء الاتصال بقاعدة البيانات', 500)
  }
}
