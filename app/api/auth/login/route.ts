import { NextRequest, NextResponse } from 'next/server';
import { eq } from 'drizzle-orm';
import { db } from '@/lib/db';
import { users } from '@/lib/db/schema';
import { createSession } from '@/lib/auth';

export async function POST(request: NextRequest) {
  try {
    const body = await request.json().catch(() => ({}));
    const rawCode =
      typeof body?.empCode === 'string'
        ? body.empCode
        : typeof body?.code === 'string'
        ? body.code
        : '';

    const code = rawCode.trim();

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
      },
    });

    // نقل كوكي الجلسة إلى الرد النهائي
    const sessionCookie = tempResponse.cookies.get('treasury_session');
    if (sessionCookie) {
      response.cookies.set(sessionCookie);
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
