import { NextResponse } from 'next/server'
import { destroySession } from '@/lib/auth'

export async function POST() {
  const response = NextResponse.json({ ok: true })
  try {
    await destroySession(response)
  } catch (err) {
    console.error('[treasury] logout error:', err)
  }
  return response
}
