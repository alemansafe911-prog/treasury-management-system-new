import { NextResponse } from 'next/server'
import { getSessionUser, jsonError, touchPrimarySession } from '@/lib/auth'

export async function GET() {
  try {
    await touchPrimarySession()
    const user = await getSessionUser()
    if (!user) return NextResponse.json({ user: null })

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
