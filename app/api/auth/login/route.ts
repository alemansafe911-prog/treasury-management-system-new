import { NextRequest, NextResponse } from 'next/server';
import { eq } from 'drizzle-orm';
import { db, ensureSchema } from '@/lib/db';
import { users } from '@/lib/db/schema';
import { createSession, SESSION_COOKIE, verifyPassword } from '@/lib/auth';

export async function POST(request: NextRequest) {
  try {
    await ensureSchema();
    const body = await request.json().catch(() => ({}));
    const rawCode =
      typeof body?.empCode === 'string'
        ? body.empCode
        : typeof body?.code === 'string'
        ? body.code
        : '';

    const code = rawCode.trim();
    const password = typeof body?.password === 'string' ? body.password : '';

    if (!code || code.length > 32) {
      return NextResponse.json(
        { error: 'يرجى إدخال كود وظيفي صحيح' },
        { status: 400 }
      );
    }

    const [user] = await db
      .select()
      .from(users)
      .where(eq(users.empCode, code))
      .limit(1);

    if (!user) {
      return NextResponse.json(
        { error: 'الكود الوظيفي غير صحيح أو غير مسجل في النظام' },
        { status: 401 }
      );
    }

    // لا يطلب باسورد إلا إذا كان الموظف أنشأ باسورد فعلياً بصيغة النظام الجديدة (salt:hash)
    const storedHash = typeof user.passwordHash === 'string' ? user.passwordHash.trim() : '';
    const hasValidNewPassword = /^[0-9a-f]{32}:[0-9a-f]{128}$/i.test(storedHash);

    if (hasValidNewPassword) {
      if (!password) {
        return NextResponse.json(
          { error: 'هذا الحساب محمي بكلمة مرور، يرجى إدخال كلمة المرور للمتابعة', requiresPassword: true },
          { status: 401 }
        );
      }
      const isValid = await verifyPassword(password, storedHash);
      if (!isValid) {
        return NextResponse.json(
          { error: 'كلمة المرور غير صحيحة', requiresPassword: true },
          { status: 401 }
        );
      }
    }

    const tempResponse = NextResponse.json({ success: true });
    const { isReadOnly } = await createSession(tempResponse, user.id);

    const response = NextResponse.json({
      success: true,
      isReadOnly,
      user: {
        id: user.id,
        code: user.empCode,
        empCode: user.empCode,
        name: user.name,
        isAdmin: Boolean(user.isAdmin),
        isReadOnly,
        hasPassword: hasValidNewPassword,
      },
    });

    const sessionCookie = tempResponse.cookies.get(SESSION_COOKIE);
    if (sessionCookie?.value) {
      response.cookies.set(SESSION_COOKIE, sessionCookie.value, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        path: '/',
        maxAge: 30 * 24 * 60 * 60,
      });
    }

    return response;
  } catch (err) {
    console.error('[Treasury] Login error:', err);
    return NextResponse.json(
      { error: 'تعذر الاتصال بقاعدة البيانات' },
      { status: 500 }
    );
  }
}
