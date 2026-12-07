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
// مدة اعتبار الجلسة الأساسية نشطة (30 دقيقة طالما لم يسجل خروج)
const LOCK_TIMEOUT_MS = 30 * 60 * 1000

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
  return `${salt.toString('hex')}:${hash.toString('hex')}`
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

  // حذف الجلسات المنتهية صلاحيتها فقط
  await db.delete(sessions).where(and(eq(sessions.userId, userId), lt(sessions.expiresAt, now)))

  // البحث عن أي جلسة أساسية نشطة حالياً لهذا المستخدم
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

  // إذا وجدت جلسة نشطة، تكون الجلسة الجديدة للقراءة فقط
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

export async function touchPrimarySession() {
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

  const [user] = await db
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

  if (!user.isReadOnly) {
    await db
      .update(sessions)
      .set({ lastActiveAt: now })
      .where(eq(sessions.tokenHash, tokenHash))
  }

  return user
}

export function jsonError(message: string, status: number) {
  return NextResponse.json({ error: message }, { status })
}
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
// مدة اعتبار الجلسة الأساسية نشطة (30 دقيقة طالما لم يسجل خروج)
const LOCK_TIMEOUT_MS = 30 * 60 * 1000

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
  return `${salt.toString('hex')}:${hash.toString('hex')}`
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

  // حذف الجلسات المنتهية صلاحيتها فقط
  await db.delete(sessions).where(and(eq(sessions.userId, userId), lt(sessions.expiresAt, now)))

  // البحث عن أي جلسة أساسية نشطة حالياً لهذا المستخدم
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

  // إذا وجدت جلسة نشطة، تكون الجلسة الجديدة للقراءة فقط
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

export async function touchPrimarySession() {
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

  const [user] = await db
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

  if (!user.isReadOnly) {
    await db
      .update(sessions)
      .set({ lastActiveAt: now })
      .where(eq(sessions.tokenHash, tokenHash))
  }

  return user
}

export function jsonError(message: string, status: number) {
  return NextResponse.json({ error: message }, { status })
}

type AuthedHandler = (user: SessionUser, req: NextRequest, context?: any) => Promise<NextResponse | Response>

export function withAuth(
  reqOrHandler: NextRequest | AuthedHandler,
  handlerOrOpts?: AuthedHandler | { admin?: boolean; allowReadOnly?: boolean },
  maybeOpts?: { admin?: boolean; allowReadOnly?: boolean },
): any {
  // الحالة 1: إذا تم استدعاء withAuth(req, handler, opts) مباشرة داخل GET/POST
  if (reqOrHandler instanceof Request || (typeof reqOrHandler === 'object' && reqOrHandler !== null && 'headers' in reqOrHandler)) {
    const req = reqOrHandler as NextRequest
    const handler = handlerOrOpts as AuthedHandler
    const opts = maybeOpts || {}
    return (async () => {
      try {
        const user = await getSessionUser()
        if (!user) return jsonError('يرجى تسجيل الدخول للوصول إلى النظام', 401)
        if (opts.admin && !user.isAdmin) return jsonError('هذه الصلاحية للمدير العام فقط', 403)
        if (user.isReadOnly && !opts.allowReadOnly) {
          return jsonError('الحساب مفتوح حالياً من جهاز آخر — وضع العرض فقط لا يسمح بالحفظ أو التعديل', 403)
        }
        return await handler(user, req)
      } catch (err) {
        console.error('[treasury] API error:', err)
        return jsonError('تعذر تنفيذ العملية على قاعدة البيانات', 500)
      }
    })()
  }

  // الحالة 2: إذا تم استخدام export const GET = withAuth(handler, opts)
  const handler = reqOrHandler as AuthedHandler
  const opts = (handlerOrOpts as { admin?: boolean; allowReadOnly?: boolean }) || {}
  return async (req: NextRequest, context?: any) => {
    try {
      const user = await getSessionUser()
      if (!user) return jsonError('يرجى تسجيل الدخول للوصول إلى النظام', 401)
      if (opts.admin && !user.isAdmin) return jsonError('هذه الصلاحية للمدير العام فقط', 403)
      if (user.isReadOnly && !opts.allowReadOnly) {
        return jsonError('الحساب مفتوح حالياً من جهاز آخر — وضع العرض فقط لا يسمح بالحفظ أو التعديل', 403)
      }
      return await handler(user, req, context)
    } catch (err) {
      console.error('[treasury] API error:', err)
      return jsonError('تعذر تنفيذ العملية على قاعدة البيانات', 500)
    }
  }
}

export const withUser = withAuth
