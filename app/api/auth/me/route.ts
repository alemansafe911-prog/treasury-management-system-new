import { NextResponse } from 'next/server'
import { getSessionUser, touchPrimarySession, jsonError } from '@/lib/auth'

export async function GET() {
  try {
    const user = await getSessionUser()
    if (!user) return NextResponse.json({ user: null })

    // إذا كان المستخدم هو الجلسة الأساسية، نحدّث وقت نشاطه ليظل الجهاز الآخر في وضع القراءة فقط
    if (!user.isReadOnly) {
      await touchPrimarySession()
    }

    return NextResponse.json({
      user: {
        code: user.empCode,
        name: user.name,
        isAdmin: user.isAdmin,
        isReadOnly: user.isReadOnly,
      },
    })
  } catch (err) {
    console.error('[treasury] session error:', err)
    return jsonError('تعذر الاتصال بقاعدة البيانات', 500)
  }
}
