import { NextResponse } from 'next/server'
import { and, desc, eq, inArray, sql } from 'drizzle-orm'
import { db } from '@/lib/db'
import { records } from '@/lib/db/schema'
import { jsonError, withAuth } from '@/lib/auth'

const MAX_BATCH = 500

type ClientRecord = { serial?: unknown; type?: unknown; timestamp?: unknown; [key: string]: unknown }

export async function GET() {
return withUser(async (user) => {
    const rows = await db
      .select({ data: records.data })
      .from(records)
      .where(eq(records.userId, user.id))
      .orderBy(desc(records.recordTimestamp), desc(records.id))
return NextResponse.json({ records: rows.map((r) => r.data) })
   }, { allowReadOnly: true })
}

/** Inserts new records or updates existing ones (matched by serial). */
export async function POST(request: Request) {
  return withUser(async (user) => {
    const body = await request.json().catch(() => null)
    const incoming: ClientRecord[] = Array.isArray(body?.records) ? body.records : []
    if (incoming.length === 0) return NextResponse.json({ saved: 0 })
    if (incoming.length > MAX_BATCH) return jsonError(`الحد الأقصى ${MAX_BATCH} سجل في الطلب الواحد`, 400)

    const values = incoming
      .filter((r) => r && typeof r === 'object' && typeof r.serial === 'string' && r.serial.length > 0)
      .map((r) => ({
        userId: user.id,
        serial: String(r.serial).slice(0, 100),
        recordType: typeof r.type === 'string' ? r.type.slice(0, 50) : null,
        recordTimestamp: Number.isFinite(Number(r.timestamp)) ? Math.trunc(Number(r.timestamp)) : Date.now(),
        data: r,
      }))
    if (values.length === 0) return jsonError('بيانات السجلات غير صالحة', 400)

    await db
      .insert(records)
      .values(values)
      .onConflictDoUpdate({
        target: [records.userId, records.serial],
        set: {
          data: sql`excluded.data`,
          recordType: sql`excluded.record_type`,
          recordTimestamp: sql`excluded.record_timestamp`,
        },
      })
    return NextResponse.json({ saved: values.length })
  })
}

export async function DELETE(request: Request) {
  return withUser(async (user) => {
    const body = await request.json().catch(() => null)
    const serials: string[] = Array.isArray(body?.serials)
      ? body.serials.filter((s: unknown): s is string => typeof s === 'string')
      : []
    if (serials.length === 0) return NextResponse.json({ deleted: 0 })
    if (serials.length > 5000) return jsonError('عدد كبير جداً من السجلات', 400)
    const deleted = await db
      .delete(records)
      .where(and(eq(records.userId, user.id), inArray(records.serial, serials)))
      .returning({ id: records.id })
    return NextResponse.json({ deleted: deleted.length })
  })
}
