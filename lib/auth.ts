import { createHash, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';
import { and, eq, lt } from 'drizzle-orm';
import { db, ensureSchema } from './db';
import { sessions, users } from './db/schema';

const scrypt = promisify(scryptCb) as (pw: string, salt: Buffer, keylen: number) => Promise<Buffer>;

export const SESSION_COOKIE = 'treasury_session';
const SESSION_DAYS = 30;
const LOCK_TIMEOUT_MS = 90 * 1000;

export type SessionUser = {
  id: number;
  empCode: string;
  name: string;
  isAdmin: boolean;
  isReadOnly: boolean;
  hasPassword: boolean;
};

export async function hashPassword(password: string) {
  const salt = randomBytes(16);
  const hash = await scrypt(password, salt, 64);
  return `${salt.toString('hex')}:${hash.toString('hex')}`;
}

export async function verifyPassword(password: string, stored: string) {
  try {
    const [saltHex, hashHex] = stored.split(':');
    if (!saltHex || !hashHex) return false;
    const salt = Buffer.from(saltHex, 'hex');
    const storedHash = Buffer.from(hashHex, 'hex');
    const derivedHash = await scrypt(password, salt, 64);
    if (storedHash.length !== derivedHash.length) return false;
    return timingSafeEqual(storedHash, derivedHash);
  } catch {
    return false;
  }
}

function hashToken(token: string) {
  return createHash('sha256').update(token).digest('hex');
}

function cookieOptions(maxAge: number) {
  const isProd = process.env.NODE_ENV === 'production';
  return {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax' as const,
    path: '/',
    maxAge,
  };
}

function toTimestampMs(val: unknown): number {
  if (!val) return 0;
  if (val instanceof Date) return val.getTime();
  if (typeof val === 'number') {
    return val < 1e12 ? val * 1000 : val;
  }
  const parsed = Date.parse(String(val));
  return Number.isNaN(parsed) ? 0 : parsed;
}

export async function createSession(response: NextResponse, userId: number) {
  await ensureSchema();
  const now = new Date();
  const nowMs = now.getTime();
  const activeThresholdMs = nowMs - LOCK_TIMEOUT_MS;

  await db.delete(sessions).where(and(eq(sessions.userId, userId), lt(sessions.expiresAt, now)));

  try {
    const existingToken = (await cookies()).get(SESSION_COOKIE)?.value;
    if (existingToken) {
      await db.delete(sessions).where(eq(sessions.tokenHash, hashToken(existingToken)));
    }
  } catch {}

  const existingSessions = await db
    .select({
      tokenHash: sessions.tokenHash,
      isReadOnly: sessions.isReadOnly,
      lastActiveAt: sessions.lastActiveAt,
      expiresAt: sessions.expiresAt,
    })
    .from(sessions)
    .where(eq(sessions.userId, userId));

  const hasActivePrimary = existingSessions.some((s) => {
    const ro = Boolean(s.isReadOnly) || String(s.isReadOnly) === '1' || String(s.isReadOnly) === 'true';
    if (ro) return false;
    const expiresMs = toTimestampMs(s.expiresAt);
    const lastActiveMs = toTimestampMs(s.lastActiveAt);
    return expiresMs > nowMs && (lastActiveMs === 0 || lastActiveMs > activeThresholdMs);
  });

  const isReadOnly = hasActivePrimary;

  const token = randomBytes(32).toString('base64url');
  const expiresAt = new Date(nowMs + SESSION_DAYS * 24 * 60 * 60 * 1000);

  await db.insert(sessions).values({
    tokenHash: hashToken(token),
    userId,
    isReadOnly,
    lastActiveAt: now,
    expiresAt,
  });

  response.cookies.set(SESSION_COOKIE, token, cookieOptions(SESSION_DAYS * 24 * 60 * 60));
  return { isReadOnly };
}

export async function destroySession(response: NextResponse) {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (token) {
    await db.delete(sessions).where(eq(sessions.tokenHash, hashToken(token)));
  }
  response.cookies.set(SESSION_COOKIE, '', cookieOptions(0));
}

export async function touchPrimarySession() {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token) return;
  const tokenHash = hashToken(token);
  await db
    .update(sessions)
    .set({ lastActiveAt: new Date() })
    .where(eq(sessions.tokenHash, tokenHash));
}

export async function getSessionUser(): Promise<SessionUser | null> {
  await ensureSchema();
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token) return null;
  const tokenHash = hashToken(token);
  const now = new Date();
  const nowMs = now.getTime();

  const [row] = await db
    .select({
      id: users.id,
      empCode: users.empCode,
      name: users.name,
      passwordHash: users.passwordHash,
      isAdmin: users.isAdmin,
      isReadOnly: sessions.isReadOnly,
      lastActiveAt: sessions.lastActiveAt,
      expiresAt: sessions.expiresAt,
    })
    .from(sessions)
    .innerJoin(users, eq(users.id, sessions.userId))
    .where(eq(sessions.tokenHash, tokenHash))
    .limit(1);

  if (!row) return null;

  if (toTimestampMs(row.expiresAt) <= nowMs) {
    await db.delete(sessions).where(eq(sessions.tokenHash, tokenHash));
    return null;
  }

  const activeSessions = await db
    .select({
      tokenHash: sessions.tokenHash,
      isReadOnly: sessions.isReadOnly,
      expiresAt: sessions.expiresAt,
    })
    .from(sessions)
    .where(eq(sessions.userId, row.id));

  const validSessions = activeSessions.filter((s) => toTimestampMs(s.expiresAt) > nowMs);

  const primarySession = validSessions[0];
  const isCurrentPrimary = primarySession && primarySession.tokenHash === tokenHash;

  const effectiveReadOnly = Boolean(!isCurrentPrimary);

  if (effectiveReadOnly !== Boolean(row.isReadOnly)) {
    await db
      .update(sessions)
      .set({ isReadOnly: effectiveReadOnly })
      .where(eq(sessions.tokenHash, tokenHash));
  } else if (!effectiveReadOnly) {
    await db
      .update(sessions)
      .set({ lastActiveAt: now })
      .where(eq(sessions.tokenHash, tokenHash));
  }

  return {
    id: row.id,
    empCode: row.empCode,
    name: row.name,
    isAdmin: Boolean(row.isAdmin),
    isReadOnly: effectiveReadOnly,
    hasPassword: Boolean(row.passwordHash),
  };
}

export function jsonError(message: string, status: number) {
  return NextResponse.json({ error: message }, { status });
}

type AuthedHandler = (user: SessionUser) => Promise<NextResponse | Response>;

export async function withAuth(
  handler: AuthedHandler,
  opts: { admin?: boolean; allowReadOnly?: boolean } = {}
) {
  try {
    const user = await getSessionUser();
    if (!user) return jsonError('يرجى تسجيل الدخول للوصول إلى النظام', 401);
    if (opts.admin && !user.isAdmin) return jsonError('هذه الصلاحية للمدير العام فقط', 403);
    if (user.isReadOnly && !opts.allowReadOnly) {
      return jsonError('الحساب مفتوح حالياً من جهاز آخر — وضع العرض فقط لا يسمح بالتعديل', 403);
    }
    return await handler(user);
  } catch (err) {
    console.error('[Treasury API error]:', err);
    return jsonError('تعذر تنفيذ العملية على الخادم', 500);
  }
}

export const withUser = withAuth;
