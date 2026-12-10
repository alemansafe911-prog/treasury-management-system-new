import { NextRequest, NextResponse } from 'next/server';
import { eq } from 'drizzle-orm';
import { db } from '@/lib/db';
import { users } from '@/lib/db/schema';
import { withAuth, hashPassword, verifyPassword, jsonError } from '@/lib/auth';

export async function POST(request: NextRequest) {
  return withAuth(async (sessionUser) => {
    const body = await request.json().catch(() => ({}));
    const currentPassword = typeof body?.currentPassword === 'string' ? body.currentPassword : '';
    const newPassword = typeof body?.newPassword === 'string' ? body.newPassword.trim() : '';
    const removePassword = Boolean(body?.removePassword);

    const [dbUser] = await db
      .select({ id: users.id, passwordHash: users.passwordHash })
      .from(users)
      .where(eq(users.id, sessionUser.id))
      .limit(1);

    if (!dbUser) {
      return jsonError('المستخدم غير موجود', 404);
    }

    // إذا كان الحساب لديه كلمة مرور حالية، يجب التحقق منها قبل التغيير أو الإلغاء
    if (dbUser.passwordHash) {
      if (!currentPassword) {
        return jsonError('يرجى إدخال كلمة المرور الحالية أولاً', 400);
      }
      const isCurrentValid = await verifyPassword(currentPassword, dbUser.passwordHash);
      if (!isCurrentValid) {
        return jsonError('كلمة المرور الحالية غير صحيحة', 401);
      }
    }

    // خيار إلغاء كلمة المرور والعودة للدخول بالكود الوظيفي فقط
    if (removePassword) {
      await db
        .update(users)
        .set({ passwordHash: null, updatedAt: new Date() })
        .where(eq(users.id, sessionUser.id));

      return NextResponse.json({
        success: true,
        hasPassword: false,
        message: 'تم إلغاء كلمة المرور بنجاح، يمكنك الآن الدخول بالكود الوظيفي فقط',
      });
    }

    // التحقق من صحة كلمة المرور الجديدة
    if (!newPassword || newPassword.length < 4) {
      return jsonError('يجب أن تتكون كلمة المرور الجديدة من 4 أحرف أو أرقام على الأقل', 400);
    }

    const hashed = await hashPassword(newPassword);
    await db
      .update(users)
      .set({ passwordHash: hashed, updatedAt: new Date() })
      .where(eq(users.id, sessionUser.id));

    return NextResponse.json({
      success: true,
      hasPassword: true,
      message: 'تم حفظ كلمة المرور لحسابك بنجاح',
    });
  });
}
