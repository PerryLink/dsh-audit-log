import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { appendFile, mkdtemp, readFile, rm, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { promisify } from 'node:util'
import {
  appendEvent,
  applyRetention,
  canonical,
  computeRecordHash,
  createAuditLog,
  defaultPath,
  exportEvents,
  hashDetail,
  normalizeOptions,
  pruneLog,
  scrubString,
  scrubValue,
  sha256,
  tailEvents,
  toSiem,
  verifyLog,
} from '../lib/audit.mjs'

const execFileAsync = promisify(execFile)
const DAY = 86_400_000

async function workspace(t) {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-audit-log-'))
  t.after(async () => { await rm(dir, { recursive: true, force: true }) })
  return { dir, path: join(dir, 'audit', 'audit.jsonl') }
}

async function readLines(path) {
  const text = await readFile(path, 'utf8')
  return text.trim() === '' ? [] : text.trim().split('\n').map((line) => JSON.parse(line))
}

function tsAt(base, offsetMs = 0) {
  return new Date(base + offsetMs).toISOString()
}

// ---------------------------------------------------------------------------
// Append / chain
// ---------------------------------------------------------------------------

test('append builds a verifiable hash chain and returns id/seq/hash', async (t) => {
  const { path } = await workspace(t)
  const base = Date.parse('2026-12-14T00:00:00.000Z')

  const first = appendEvent({ type: 'session.start', actor: 'user', sessionId: 's1' }, { path, now: tsAt(base) })
  const second = appendEvent({
    type: 'tool.call',
    actor: 'agent',
    sessionId: 's1',
    tool: 'read',
    target: '/tmp/a',
    outcome: 'success',
    detail: { path: '/tmp/a', offset: 0 },
    evidence: { bytes: 12, ok: true },
  }, { path, now: tsAt(base, 1000) })
  const third = appendEvent({
    type: 'tool.result',
    actor: 'agent',
    sessionId: 's1',
    tool: 'read',
    target: '/tmp/a',
    outcome: 'success',
  }, { path, now: tsAt(base, 2000) })

  assert.equal(first.seq, 1)
  assert.equal(first.prev, null)
  assert.equal(first.pruned, 0)
  assert.equal(second.seq, 2)
  assert.equal(second.prev, first.hash)
  assert.equal(third.seq, 3)
  assert.equal(third.prev, second.hash)
  assert.match(first.hash, /^[0-9a-f]{64}$/)
  assert.match(first.id, /^[0-9a-f-]{36}$/)
  assert.equal(first.ts, '2026-12-14T00:00:00.000Z')
  assert.notEqual(first.id, second.id)

  const lines = await readLines(path)
  assert.equal(lines.length, 3)
  // hash = sha256(prevHash + '\n' + canonical(payload))
  for (const record of lines) {
    const { hash, ...payload } = record
    assert.equal(hash, sha256(`${payload.prev ?? ''}\n${canonical(payload)}`))
    assert.equal(computeRecordHash(record), record.hash)
  }
  assert.equal(lines[1].detailHash, hashDetail({ path: '/tmp/a', offset: 0 }))
  assert.deepEqual(lines[1].evidence, { bytes: 12, ok: true })
  assert.equal(lines[1].detail, undefined)

  const verdict = verifyLog({ path })
  assert.equal(verdict.ok, true)
  assert.equal(verdict.valid, true)
  assert.equal(verdict.count, 3)
  assert.equal(verdict.firstBad, null)
  assert.deepEqual(verdict.head, { seq: 3, hash: third.hash })
  assert.equal(verdict.anchor, null)
})

test('a missing log verifies as an empty valid log', async (t) => {
  const { path } = await workspace(t)
  const verdict = verifyLog({ path })
  assert.equal(verdict.ok, true)
  assert.equal(verdict.valid, true)
  assert.equal(verdict.count, 0)
  assert.equal(verdict.head, null)
  assert.equal(verdict.anchor, null)
  assert.equal(verdict.firstBad, null)
})

test('append validates input and never writes a rejected event', async (t) => {
  const { path } = await workspace(t)
  assert.throws(() => appendEvent({}, { path }), /type is required/)
  assert.throws(() => appendEvent({ type: '   ' }, { path }), /type must not be empty/)
  assert.throws(() => appendEvent({ type: 'x', actor: 42 }, { path }), /actor must be a string/)
  assert.throws(() => appendEvent({ type: 'x', target: 't'.repeat(2049) }, { path }), /target exceeds 2048/)
  assert.throws(() => appendEvent({ type: 'x', detailHash: 'abc' }, { path }), /64-character hex/)
  assert.throws(() => appendEvent({ type: 'x', detail: { a: 1 }, detailHash: '0'.repeat(64) }, { path }), /does not match/)
  assert.throws(() => appendEvent({ type: 'x', evidence: { blob: 'a'.repeat(2048) } }, { path, maxEvidenceBytes: 1024 }), /maxEvidenceBytes/)
  assert.throws(() => appendEvent({ type: 'x', detail: { blob: 'a'.repeat(2048) } }, { path, maxDetailBytes: 512 }), /maxDetailBytes/)
  assert.throws(() => appendEvent({ type: 'x', evidence: (() => { const a = {}; a.self = a; return a })() }, { path }), /not JSON-serializable/)
  assert.equal(verifyLog({ path }).count, 0)
})

test('detail is hashed and never persisted; explicit detailHash is accepted', async (t) => {
  const { path } = await workspace(t)
  const marker = 'detail-only-marker-7f3e2d'
  const rec = appendEvent({ type: 'config.change', detail: { note: marker } }, { path })
  assert.equal(rec.detailHash, hashDetail({ note: marker }))
  assert.equal((await readFile(path, 'utf8')).includes(marker), false)

  const digest = hashDetail({ action: 'rotate', n: 2 }).toUpperCase()
  const rec2 = appendEvent({ type: 'config.change', detailHash: digest }, { path })
  assert.equal(rec2.detailHash, digest.toLowerCase())
  assert.equal(verifyLog({ path }).ok, true)
})

// ---------------------------------------------------------------------------
// Tamper / break detection
// ---------------------------------------------------------------------------

test('verify detects payload tampering as hash-mismatch at the first bad point', async (t) => {
  const { path } = await workspace(t)
  const recs = [
    appendEvent({ type: 'a', outcome: 'success' }, { path }),
    appendEvent({ type: 'b', outcome: 'success' }, { path }),
    appendEvent({ type: 'c', outcome: 'success' }, { path }),
  ]
  const lines = await readLines(path)
  lines[1].outcome = 'failure'
  await writeFile(path, `${lines.map((l) => JSON.stringify(l)).join('\n')}\n`)

  const verdict = verifyLog({ path })
  assert.equal(verdict.ok, false)
  assert.equal(verdict.valid, false)
  assert.equal(verdict.count, 1)
  assert.equal(verdict.firstBad.index, 1)
  assert.equal(verdict.firstBad.line, 2)
  assert.equal(verdict.firstBad.seq, 2)
  assert.equal(verdict.firstBad.id, recs[1].id)
  assert.equal(verdict.firstBad.reason, 'hash-mismatch')
})

test('verify detects reordering, deletion and broken links', async (t) => {
  {
    const { path } = await workspace(t)
    appendEvent({ type: 'a' }, { path })
    appendEvent({ type: 'b' }, { path })
    appendEvent({ type: 'c' }, { path })
    const lines = await readLines(path)
    await writeFile(path, `${[lines[0], lines[2], lines[1]].map((l) => JSON.stringify(l)).join('\n')}\n`)
    const verdict = verifyLog({ path })
    assert.equal(verdict.ok, false)
    assert.equal(verdict.firstBad.index, 1)
    assert.equal(verdict.firstBad.reason, 'prev-mismatch')
  }
  {
    const { path } = await workspace(t)
    appendEvent({ type: 'a' }, { path })
    appendEvent({ type: 'b' }, { path })
    appendEvent({ type: 'c' }, { path })
    const lines = await readLines(path)
    await writeFile(path, `${[lines[0], lines[2]].map((l) => JSON.stringify(l)).join('\n')}\n`)
    const verdict = verifyLog({ path })
    assert.equal(verdict.ok, false)
    assert.equal(verdict.firstBad.index, 1)
    assert.equal(verdict.firstBad.reason, 'prev-mismatch')
  }
  {
    const { path } = await workspace(t)
    appendEvent({ type: 'a' }, { path })
    appendEvent({ type: 'b' }, { path })
    const lines = await readLines(path)
    await writeFile(path, `${JSON.stringify(lines[1])}\n`)
    const verdict = verifyLog({ path })
    assert.equal(verdict.ok, false)
    assert.equal(verdict.firstBad.index, 0)
    assert.equal(verdict.firstBad.reason, 'prev-mismatch')
  }
})

test('verify detects a deleted tail via the state head', async (t) => {
  const { path } = await workspace(t)
  const recs = [
    appendEvent({ type: 'a' }, { path }),
    appendEvent({ type: 'b' }, { path }),
    appendEvent({ type: 'c' }, { path }),
  ]
  const lines = await readLines(path)
  await writeFile(path, `${lines.slice(0, 2).map((l) => JSON.stringify(l)).join('\n')}\n`)
  const verdict = verifyLog({ path })
  assert.equal(verdict.ok, false)
  assert.equal(verdict.count, 2)
  assert.equal(verdict.firstBad.index, 2)
  assert.equal(verdict.firstBad.seq, 2)
  assert.equal(verdict.firstBad.id, recs[1].id)
  assert.equal(verdict.firstBad.reason, 'truncated-tail')
})

test('verify detects entries appended behind the state snapshot (forged tail)', async (t) => {
  const { path } = await workspace(t)
  const recs = [
    appendEvent({ type: 'a' }, { path }),
    appendEvent({ type: 'b' }, { path }),
    appendEvent({ type: 'c' }, { path }),
  ]
  const base = {
    v: 1,
    id: 'forged-id',
    seq: 4,
    ts: new Date().toISOString(),
    type: 'forged',
    actor: 'attacker',
    sessionId: null,
    tool: null,
    target: null,
    outcome: null,
    detailHash: null,
    evidence: null,
    prev: recs[2].hash,
  }
  const forged = { ...base, hash: sha256(`${base.prev}\n${canonical(base)}`) }
  await appendFile(path, `${JSON.stringify(forged)}\n`)

  const verdict = verifyLog({ path })
  assert.equal(verdict.ok, false)
  assert.equal(verdict.count, 4)
  assert.equal(verdict.firstBad.index, 3)
  assert.equal(verdict.firstBad.seq, 4)
  assert.equal(verdict.firstBad.id, 'forged-id')
  assert.equal(verdict.firstBad.reason, 'head-mismatch')
})

test('verify reports invalid JSON, invalid state and missing anchor', async (t) => {
  {
    const { path } = await workspace(t)
    appendEvent({ type: 'a' }, { path })
    appendEvent({ type: 'b' }, { path })
    await appendFile(path, 'not-json\n')
    const verdict = verifyLog({ path })
    assert.equal(verdict.ok, false)
    assert.equal(verdict.count, 2)
    assert.equal(verdict.firstBad.index, 2)
    assert.equal(verdict.firstBad.line, 3)
    assert.equal(verdict.firstBad.reason, 'invalid-json')
  }
  {
    const { path } = await workspace(t)
    appendEvent({ type: 'a' }, { path })
    await writeFile(`${path}.state.json`, '{broken')
    const verdict = verifyLog({ path })
    assert.equal(verdict.ok, false)
    assert.equal(verdict.firstBad.index, -1)
    assert.equal(verdict.firstBad.reason, 'state-invalid')
    assert.throws(() => appendEvent({ type: 'b' }, { path }), /state is invalid/)
  }
  {
    const { path } = await workspace(t)
    const a = appendEvent({ type: 'a' }, { path, maxEntries: 1 })
    const b = appendEvent({ type: 'b' }, { path, maxEntries: 1 })
    assert.equal(a.seq, 1)
    assert.equal(b.seq, 2)
    await unlink(`${path}.state.json`)
    const verdict = verifyLog({ path })
    assert.equal(verdict.ok, false)
    assert.equal(verdict.firstBad.index, 0)
    assert.equal(verdict.firstBad.seq, 2)
    assert.equal(verdict.firstBad.reason, 'missing-anchor')
    assert.throws(() => appendEvent({ type: 'c' }, { path }), /state file is missing/)
  }
})

test('a genesis log remains verifiable when its state file is missing and can be extended', async (t) => {
  const { path } = await workspace(t)
  appendEvent({ type: 'a' }, { path })
  appendEvent({ type: 'b' }, { path })
  await unlink(`${path}.state.json`)
  const before = verifyLog({ path })
  assert.equal(before.ok, true)
  assert.equal(before.count, 2)
  // The next append rebuilds the state snapshot from the genesis log.
  const third = appendEvent({ type: 'c' }, { path })
  assert.equal(third.seq, 3)
  const after = verifyLog({ path })
  assert.equal(after.ok, true)
  assert.equal(after.count, 3)
})

test('append refuses to extend a log whose tail does not match the state', async (t) => {
  const { path } = await workspace(t)
  appendEvent({ type: 'a' }, { path })
  appendEvent({ type: 'b' }, { path })
  const lines = await readLines(path)
  await writeFile(path, `${JSON.stringify(lines[0])}\n`)
  assert.throws(() => appendEvent({ type: 'c' }, { path }), /tail does not match state/)
  assert.throws(() => pruneLog({ path }), /tail does not match state/)
})

// ---------------------------------------------------------------------------
// Export / tail
// ---------------------------------------------------------------------------

async function seedForExport(t) {
  const { path } = await workspace(t)
  const base = Date.parse('2026-12-14T10:00:00.000Z')
  const a = appendEvent({
    type: 'tool.call',
    actor: 'agent',
    sessionId: 's1',
    tool: 'read',
    target: '/w/a',
    outcome: 'success',
    detail: { path: '/w/a' },
    evidence: { ok: true },
  }, { path, now: tsAt(base) })
  const b = appendEvent({
    type: 'policy.deny',
    actor: 'policy',
    sessionId: 's1',
    tool: 'bash',
    target: 'rm -rf /',
    outcome: 'denied',
    evidence: { reason: 'sandbox' },
  }, { path, now: tsAt(base, 60_000) })
  const c = appendEvent({
    type: 'tool.call',
    actor: 'agent',
    sessionId: 's1',
    tool: 'write',
    target: '/w/b',
    outcome: 'failure',
  }, { path, now: tsAt(base, 120_000) })
  return { path, base, records: [a, b, c] }
}

test('export emits JSONL and JSON with type and inclusive time filters', async (t) => {
  const { path, base, records } = await seedForExport(t)
  const t0 = tsAt(base)
  const t1 = tsAt(base, 60_000)
  const t2 = tsAt(base, 120_000)

  const all = exportEvents({ path })
  assert.equal(all.format, 'jsonl')
  assert.equal(all.count, 3)
  assert.equal(all.total, 3)
  assert.equal(all.truncated, false)
  assert.equal(all.siem, false)
  assert.ok(all.data.endsWith('\n'))
  const parsed = all.data.trim().split('\n').map((line) => JSON.parse(line))
  assert.deepEqual(parsed.map((r) => r.seq), [1, 2, 3])
  assert.equal(parsed[0].hash, records[0].hash)

  const asJson = exportEvents({ path, format: 'json' })
  assert.equal(asJson.format, 'json')
  assert.equal(asJson.count, 3)
  assert.equal(JSON.parse(asJson.data).length, 3)

  const toolCalls = exportEvents({ path, type: 'tool.call' })
  assert.equal(toolCalls.count, 2)
  assert.deepEqual(toolCalls.data.trim().split('\n').map((l) => JSON.parse(l).seq), [1, 3])

  const both = exportEvents({ path, types: ['policy.deny', 'tool.call'] })
  assert.equal(both.count, 3)
  const none = exportEvents({ path, types: ['nope'] })
  assert.equal(none.count, 0)
  assert.equal(none.data, '')
  assert.equal(exportEvents({ path, format: 'json', types: ['nope'] }).data, '[]')

  const window = exportEvents({ path, from: t1, to: t2 })
  assert.deepEqual(window.data.trim().split('\n').map((l) => JSON.parse(l).seq), [2, 3])
  const inclusive = exportEvents({ path, from: t1, to: t1 })
  assert.deepEqual(inclusive.data.trim().split('\n').map((l) => JSON.parse(l).seq), [2])
  const fromOnly = exportEvents({ path, from: Date.parse(t1) })
  assert.equal(fromOnly.count, 2)
  const toOnly = exportEvents({ path, to: t0 })
  assert.equal(toOnly.count, 1)
})

test('export supports limit/truncated and rejects invalid options', async (t) => {
  const { path } = await seedForExport(t)
  const limited = exportEvents({ path, limit: 2 })
  assert.equal(limited.count, 2)
  assert.equal(limited.total, 3)
  assert.equal(limited.truncated, true)
  assert.deepEqual(limited.data.trim().split('\n').map((l) => JSON.parse(l).seq), [1, 2])

  assert.throws(() => exportEvents({ path, format: 'xml' }), /format must be/)
  assert.throws(() => exportEvents({ path, from: 'not-a-date' }), /from is not a valid timestamp/)
  assert.throws(() => exportEvents({ path, from: '2026-12-15T00:00:00Z', to: '2026-12-14T00:00:00Z' }), /must not be later/)
  assert.throws(() => exportEvents({ path, type: 42 }), /type filter/)
  assert.throws(() => exportEvents({ path, limit: -1 }), /limit must be an integer/)
})

test('export siem mode emits flattened ECS-aligned fields', async (t) => {
  const { path, base, records } = await seedForExport(t)
  const result = exportEvents({ path, siem: true, format: 'json' })
  assert.equal(result.siem, true)
  const items = JSON.parse(result.data)
  assert.equal(items.length, 3)
  const first = items[0]
  assert.equal(first['@timestamp'], tsAt(base))
  assert.equal(first['event.kind'], 'event')
  assert.deepEqual(first['event.category'], ['audit'])
  assert.equal(first['event.action'], 'tool.call')
  assert.equal(first['event.outcome'], 'success')
  assert.equal(first['event.id'], records[0].id)
  assert.equal(first['event.sequence'], 1)
  assert.equal(first['user.name'], 'agent')
  assert.equal(first['session.id'], 's1')
  assert.equal(first['tool.name'], 'read')
  assert.equal(first['audit.target'], '/w/a')
  assert.equal(first['audit.detail_hash'], records[0].detailHash)
  assert.equal(first['audit.hash'], records[0].hash)
  assert.equal(first['audit.prev_hash'], null)
  assert.equal(first['audit.schema'], 'dsh-audit-log/v1')
  assert.deepEqual(first['audit.evidence'], { ok: true })
  assert.match(first.message, /tool\.call success actor=agent tool=read target=\/w\/a/)
  assert.equal(toSiem(records[0])['event.action'], 'tool.call')
})

test('tail returns the most recent N records in chronological order', async (t) => {
  const { path } = await seedForExport(t)
  const lastTwo = tailEvents({ path, limit: 2 })
  assert.equal(lastTwo.count, 2)
  assert.equal(lastTwo.total, 3)
  assert.deepEqual(lastTwo.events.map((r) => r.seq), [2, 3])
  assert.equal(lastTwo.events[1].type, 'tool.call')
  assert.equal(tailEvents({ path }).count, 3)
  assert.deepEqual(tailEvents({ path, limit: 99 }).events.map((r) => r.seq), [1, 2, 3])
  assert.throws(() => tailEvents({ path, limit: 0 }), /limit must be an integer/)
  assert.throws(() => tailEvents({ path, limit: 10001 }), /limit must be an integer/)
})

// ---------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------

test('maxEntries keeps the newest records and preserves a verifiable anchor', async (t) => {
  const { path } = await workspace(t)
  const base = Date.parse('2026-12-14T00:00:00.000Z')
  const recs = []
  for (let i = 0; i < 5; i += 1) {
    recs.push(appendEvent({ type: 'tool.call', target: `t${i}` }, { path, maxEntries: 3, now: tsAt(base, i * 1000) }))
  }
  assert.deepEqual(recs.map((r) => r.seq), [1, 2, 3, 4, 5])
  assert.deepEqual(recs.map((r) => r.pruned), [0, 0, 0, 1, 1])

  const lines = await readLines(path)
  assert.deepEqual(lines.map((r) => r.seq), [3, 4, 5])
  assert.equal(lines[0].prev, recs[1].hash)

  const verdict = verifyLog({ path })
  assert.equal(verdict.ok, true)
  assert.equal(verdict.count, 3)
  assert.deepEqual(verdict.anchor, { seq: 2, hash: recs[1].hash })
  assert.deepEqual(verdict.head, { seq: 5, hash: recs[4].hash })

  const sixth = appendEvent({ type: 'tool.call', target: 't5' }, { path, maxEntries: 3, now: tsAt(base, 5000) })
  assert.equal(sixth.seq, 6)
  assert.equal(sixth.prev, recs[4].hash)
  assert.equal(sixth.pruned, 1)
  const after = verifyLog({ path })
  assert.equal(after.ok, true)
  assert.equal(after.count, 3)
  assert.deepEqual(after.anchor, { seq: 3, hash: recs[2].hash })
  assert.deepEqual((await readLines(path)).map((r) => r.seq), [4, 5, 6])
})

test('retentionDays trims an expired oldest prefix without breaking the chain', async (t) => {
  const { path } = await workspace(t)
  const base = Date.parse('2026-12-01T00:00:00.000Z')
  const day = (n) => tsAt(base, n * DAY)
  const opts = { path, maxEntries: 0, retentionDays: 7 }

  const a = appendEvent({ type: 'a' }, { ...opts, now: day(0) })
  const b = appendEvent({ type: 'b' }, { ...opts, now: day(1) })
  // At day 8 the cutoff is day 1: only day 0 is strictly older.
  const c = appendEvent({ type: 'c' }, { ...opts, now: day(8) })
  assert.equal(c.pruned, 1)
  assert.deepEqual((await readLines(path)).map((r) => r.seq), [2, 3])
  let verdict = verifyLog({ path })
  assert.equal(verdict.ok, true)
  assert.deepEqual(verdict.anchor, { seq: 1, hash: a.hash })
  assert.deepEqual(verdict.head, { seq: 3, hash: c.hash })

  // At day 10 the cutoff is day 3: seq 2 (day 1) expires; seq 3 (day 8) stays.
  const d = appendEvent({ type: 'd' }, { ...opts, now: day(10) })
  assert.equal(d.pruned, 1)
  assert.equal(d.seq, 4)
  assert.equal(d.prev, c.hash)
  assert.deepEqual((await readLines(path)).map((r) => r.seq), [3, 4])
  verdict = verifyLog({ path })
  assert.equal(verdict.ok, true)
  assert.deepEqual(verdict.anchor, { seq: 2, hash: b.hash })
})

test('maxEntries 0 disables the entry cap and retentionDays 0 disables age pruning', async (t) => {
  const { path } = await workspace(t)
  const base = Date.parse('2026-12-01T00:00:00.000Z')
  for (let i = 0; i < 5; i += 1) {
    appendEvent({ type: 'x' }, { path, maxEntries: 0, retentionDays: 0, now: tsAt(base, i * 1000) })
  }
  assert.equal((await readLines(path)).length, 5)
  assert.equal(verifyLog({ path }).count, 5)
})

test('pruneLog can empty the log while keeping the anchor and later append continues the chain', async (t) => {
  const { path } = await workspace(t)
  const base = Date.parse('2026-12-01T00:00:00.000Z')
  const opts = { path, maxEntries: 0, retentionDays: 7 }
  const one = appendEvent({ type: 'one' }, { ...opts, now: tsAt(base) })

  const noop = pruneLog({ ...opts, now: tsAt(base, DAY) })
  assert.equal(noop.pruned, 0)
  assert.equal(noop.kept, 1)

  const pruned = pruneLog({ ...opts, now: tsAt(base, 10 * DAY) })
  assert.equal(pruned.pruned, 1)
  assert.equal(pruned.kept, 0)
  assert.equal(pruned.head, null)
  assert.deepEqual(pruned.anchor, { seq: 1, hash: one.hash })
  assert.equal(await readFile(path, 'utf8'), '')

  const emptyVerdict = verifyLog({ path })
  assert.equal(emptyVerdict.ok, true)
  assert.equal(emptyVerdict.count, 0)
  assert.deepEqual(emptyVerdict.anchor, { seq: 1, hash: one.hash })
  assert.equal(emptyVerdict.head, null)

  const two = appendEvent({ type: 'two' }, { ...opts, now: tsAt(base, 10 * DAY) })
  assert.equal(two.seq, 2)
  assert.equal(two.prev, one.hash)
  const after = verifyLog({ path })
  assert.equal(after.ok, true)
  assert.equal(after.count, 1)
  assert.deepEqual(after.anchor, { seq: 1, hash: one.hash })
  assert.deepEqual(after.head, { seq: 2, hash: two.hash })
})

test('applyRetention trims only a prefix and rejects malformed input', () => {
  const records = [
    { seq: 1, hash: 'a', ts: '2026-12-01T00:00:00.000Z' },
    { seq: 2, hash: 'b', ts: '2026-12-02T00:00:00.000Z' },
    { seq: 3, hash: 'c', ts: '2026-12-03T00:00:00.000Z' },
  ]
  const trimmed = applyRetention(records, { maxEntries: 2, now: '2026-12-03T00:00:00.000Z' })
  assert.deepEqual(trimmed.kept.map((r) => r.seq), [2, 3])
  assert.deepEqual(trimmed.pruned.map((r) => r.seq), [1])
  assert.throws(() => applyRetention([{ seq: 1 }], {}), /malformed/)
  assert.throws(() => applyRetention('nope', {}), /must be an array/)
})

test('normalizeOptions rejects invalid configuration', () => {
  assert.throws(() => normalizeOptions({ maxEntries: -1 }), /maxEntries/)
  assert.throws(() => normalizeOptions({ maxEntries: '10' }), /maxEntries/)
  assert.throws(() => normalizeOptions({ retentionDays: -1 }), /retentionDays/)
  assert.throws(() => normalizeOptions({ maxEvidenceBytes: 0 }), /maxEvidenceBytes/)
  assert.throws(() => normalizeOptions({ exportLimit: 10001 }), /exportLimit/)
  assert.throws(() => normalizeOptions(null), /must be an object/)
  assert.equal(defaultPath('/tmp/dsh-home').replace(/\\/g, '/').endsWith('/tmp/dsh-home/audit-log/audit.jsonl'), true)
  const resolved = normalizeOptions({ home: '/tmp/dsh-home' })
  assert.equal(resolved.path.replace(/\\/g, '/').endsWith('/tmp/dsh-home/audit-log/audit.jsonl'), true)
  assert.equal(resolved.statePath.replace(/\\/g, '/').endsWith('/tmp/dsh-home/audit-log/audit.jsonl.state.json'), true)
  assert.equal(resolved.lockPath.replace(/\\/g, '/').endsWith('/tmp/dsh-home/audit-log/audit.jsonl.lock'), true)
})

// ---------------------------------------------------------------------------
// Secret redaction
// ---------------------------------------------------------------------------

test('scrubString redacts common token shapes and key-value secrets', () => {
  const secrets = [
    'ghp_' + 'a'.repeat(36),
    'github_pat_' + 'b'.repeat(24),
    'sk-' + 'c'.repeat(32),
    'xoxb-' + 'd'.repeat(10) + '-' + 'e'.repeat(10),
    'AKIA' + 'ABCDEFGHIJKLMNOP',
    'AIza' + 'f'.repeat(35),
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl',
    'supersecretpass',
    'mykey12345',
    'tok98765',
    'abc123',
    'zyx987',
    'PEMSECRETBODY',
    'correct horse battery',
    'supersecretvalue',
    'cookieSecretValue',
    'rawjsontoken',
    'rawjsonpass',
    'awssigvalue',
    'signaturevalue',
  ]
  const pem = `-----BEGIN RSA PRIVATE KEY-----\n${secrets[12]}\n-----END RSA PRIVATE KEY-----`
  const text = [
    `Authorization: Bearer ${secrets[0]} and Basic dXNlcjpwYXNz`,
    `Authorization: ApiKey ${secrets[14]}`,
    `Cookie: sid=${secrets[15]}; theme=dark`,
    `tokens ${secrets[1]} ${secrets[2]} ${secrets[3]} ${secrets[4]} ${secrets[5]} ${secrets[6]}`,
    `https://alice:${secrets[7]}@example.com/path?api_key=${secrets[8]}&token=${secrets[9]}`,
    `password="${secrets[13]}" token=${secrets[10]} api_key: ${secrets[11]}`,
    `{"token": "${secrets[16]}", "password": "${secrets[17]}"}`,
    `https://bucket.s3.example.com/object?X-Amz-Signature=${secrets[18]}&sig=${secrets[19]}`,
    pem,
    'tokenCount=3 author=alice actor=bob outcome=success',
  ].join('\n')
  const scrubbed = scrubString(text)
  for (const secret of secrets) {
    assert.equal(scrubbed.includes(secret), false, `secret leaked: ${secret}`)
  }
  assert.match(scrubbed, /\[REDACTED\]/)
  assert.match(scrubbed, /tokenCount=3 author=alice actor=bob outcome=success/)
  assert.equal(scrubbed, scrubString(scrubbed), 'scrubbing is idempotent')
})

test('scrubValue redacts sensitive keys recursively and rejects cycles', () => {
  const safe = scrubValue({
    token: 't0psecret',
    nested: { apiKey: 'k0', refreshToken: 'r0', note: 'Bearer zzzzzzzzzz' },
    list: [{ password: 'p0', ok: 1 }],
    headers: { 'X-Api-Key': 'hk0', Cookie: 'sid=ck0' },
    authHeader: 'rawauthheadervalue',
    author: 'alice',
    tokenCount: 3,
    benign: { path: '/tmp/x', outcome: 'success' },
  })
  assert.equal(safe.token, '[REDACTED]')
  assert.equal(safe.nested.apiKey, '[REDACTED]')
  assert.equal(safe.nested.refreshToken, '[REDACTED]')
  assert.equal(safe.nested.note, 'Bearer [REDACTED]')
  assert.equal(safe.list[0].password, '[REDACTED]')
  assert.equal(safe.list[0].ok, 1)
  assert.equal(safe.headers['X-Api-Key'], '[REDACTED]')
  assert.equal(safe.headers.Cookie, '[REDACTED]')
  assert.equal(safe.authHeader, '[REDACTED]')
  assert.equal(safe.author, 'alice')
  assert.equal(safe.tokenCount, 3)
  assert.deepEqual(safe.benign, { path: '/tmp/x', outcome: 'success' })
  const cyclic = {}
  cyclic.self = cyclic
  assert.throws(() => scrubValue(cyclic), /not JSON-serializable/)
})

test('append redacts secrets in fields and evidence and never writes raw tokens', async (t) => {
  const { path } = await workspace(t)
  const bearerToken = 'ghp_' + 'z'.repeat(36)
  const rawToken = 'raw-token-value-123456'
  const rawApiKey = 'raw-api-key-value-123456'
  const rawRefresh = 'raw-refresh-token-123456'
  const rawUrlPass = 'url-password-123456'
  const rawQueryKey = 'query-key-123456'
  const rawQueryToken = 'query-token-123456'
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl'
  const pem = '-----BEGIN PRIVATE KEY-----\nPEMBODY123456\n-----END PRIVATE KEY-----'
  const detailMarker = 'detail-marker-9f8e7d6c'
  const detailSecret = 'detail-token-secret-123456'

  const evidence = {
    authorization: `Bearer ${bearerToken}`,
    token: rawToken,
    apiKey: rawApiKey,
    password: 'hunter2-password',
    nested: { refreshToken: rawRefresh, clientSecret: 'client-secret-123456', privateKey: pem },
    headers: { 'X-Api-Key': 'header-api-key-123456', Cookie: 'sid=cookie-value-123456' },
    stdout: `curl -H "Authorization: Bearer ${bearerToken}" https://user:${rawUrlPass}@api.example.com/v1?api_key=${rawQueryKey}&token=${rawQueryToken}`,
    jwt,
    note: `token=${rawToken} api_key=${rawApiKey}`,
    benign: 'tool=read outcome=success author=alice',
  }
  const record = appendEvent({
    type: 'tool.call',
    actor: 'agent',
    sessionId: 'sess-secret',
    tool: 'bash',
    target: `https://api.example.com/x?token=${rawQueryToken}`,
    outcome: 'success',
    detail: { marker: detailMarker, token: detailSecret },
    evidence,
  }, { path })

  const raw = await readFile(path, 'utf8')
  const sensitive = [
    bearerToken, rawToken, rawApiKey, rawRefresh, rawUrlPass, rawQueryKey, rawQueryToken,
    jwt, 'PEMBODY123456', 'hunter2-password', 'client-secret-123456', 'header-api-key-123456',
    'cookie-value-123456', detailMarker, detailSecret,
  ]
  for (const secret of sensitive) {
    assert.equal(raw.includes(secret), false, `raw secret leaked into log: ${secret}`)
  }
  assert.ok(raw.includes('[REDACTED]'))

  const stored = (await readLines(path))[0]
  assert.equal(stored.evidence.authorization, '[REDACTED]')
  assert.equal(stored.evidence.token, '[REDACTED]')
  assert.equal(stored.evidence.apiKey, '[REDACTED]')
  assert.equal(stored.evidence.password, '[REDACTED]')
  assert.equal(stored.evidence.nested.refreshToken, '[REDACTED]')
  assert.equal(stored.evidence.nested.clientSecret, '[REDACTED]')
  assert.equal(stored.evidence.nested.privateKey, '[REDACTED]')
  assert.equal(stored.evidence.headers['X-Api-Key'], '[REDACTED]')
  assert.equal(stored.evidence.headers.Cookie, '[REDACTED]')
  assert.equal(stored.evidence.jwt, '[REDACTED]')
  assert.equal(stored.evidence.note, 'token=[REDACTED] api_key=[REDACTED]')
  assert.equal(stored.evidence.benign, 'tool=read outcome=success author=alice')
  assert.equal(stored.evidence.stdout.includes('[REDACTED]'), true)
  assert.equal(stored.target.includes('[REDACTED]'), true)
  assert.equal(stored.detailHash, record.detailHash)
  assert.equal(stored.detail, undefined)
  assert.equal(stored.detailHash, hashDetail({ marker: detailMarker, token: detailSecret }))
  assert.equal(verifyLog({ path }).ok, true)

  // Export and tail re-apply redaction and never reveal secrets.
  for (const result of [
    exportEvents({ path, format: 'jsonl' }),
    exportEvents({ path, format: 'json', siem: true }),
    tailEvents({ path, limit: 10 }),
  ]) {
    const text = JSON.stringify(result)
    for (const secret of sensitive) {
      assert.equal(text.includes(secret), false, `raw secret leaked through read API: ${secret}`)
    }
  }
})

test('read APIs re-redact legacy or externally edited evidence (defense in depth)', async (t) => {
  const { path } = await workspace(t)
  appendEvent({ type: 'legacy', evidence: { note: 'safe' } }, { path })
  const lines = await readLines(path)
  lines[0].evidence = { authorization: 'Bearer leakedtoken1234', comment: 'token=external-secret-987' }
  await writeFile(path, `${JSON.stringify(lines[0])}\n`)

  const exported = exportEvents({ path, format: 'jsonl' })
  const tailed = tailEvents({ path, limit: 1 })
  for (const text of [exported.data, JSON.stringify(tailed)]) {
    assert.equal(text.includes('leakedtoken1234'), false)
    assert.equal(text.includes('external-secret-987'), false)
  }
  assert.match(exported.data, /\[REDACTED\]/)
  // Integrity is still reported as invalid because the stored hash no longer matches.
  assert.equal(verifyLog({ path }).ok, false)
  assert.equal(verifyLog({ path }).firstBad.reason, 'hash-mismatch')
})

test('verify and error paths do not echo raw malformed lines or thrown secrets', async (t) => {
  const rawSecret = 'sk-' + 'm'.repeat(32)
  {
    const { path } = await workspace(t)
    appendEvent({ type: 'a' }, { path })
    await appendFile(path, `Authorization: Bearer ${rawSecret}\n`)
    const verdict = verifyLog({ path })
    assert.equal(verdict.firstBad.reason, 'invalid-json')
    assert.equal(verdict.firstBad.message, 'line is not valid JSON')
    assert.equal(JSON.stringify(verdict).includes(rawSecret), false)
  }
  {
    const { path } = await workspace(t)
    appendEvent({ type: 'a' }, { path })
    await writeFile(`${path}.state.json`, rawSecret)
    const verdict = verifyLog({ path })
    assert.equal(verdict.firstBad.reason, 'state-invalid')
    assert.equal(JSON.stringify(verdict).includes(rawSecret), false)
  }
  assert.throws(
    () => scrubValue({ toJSON() { throw new Error(`Bearer ${rawSecret}`) } }),
    (error) => {
      assert.equal(error.message.includes(rawSecret), false)
      assert.match(error.message, /Bearer \[REDACTED\]/)
      return true
    },
  )
})

// ---------------------------------------------------------------------------
// Service API and cross-process concurrency
// ---------------------------------------------------------------------------

test('createAuditLog exposes a bound append/verify/export/tail/prune service', async (t) => {
  const { dir, path } = await workspace(t)
  const audit = createAuditLog({ path, maxEntries: 50 })
  assert.equal(Object.isFrozen(audit), true)
  assert.equal(audit.path, path)
  assert.equal(audit.maxEntries, 50)
  assert.equal(audit.retentionDays, 0)

  const first = audit.append({ type: 'svc.event', actor: 'plugin:demo', target: 't1' })
  const second = audit.append({ type: 'svc.event', actor: 'plugin:demo', target: 't2' })
  assert.equal(first.seq, 1)
  assert.equal(second.seq, 2)
  assert.equal(second.prev, first.hash)

  const verdict = audit.verify()
  assert.equal(verdict.ok, true)
  assert.equal(verdict.count, 2)

  const tailOne = audit.tail(1)
  assert.equal(tailOne.count, 1)
  assert.equal(tailOne.total, 2)
  assert.equal(tailOne.events[0].seq, 2)
  assert.equal(audit.tail({ limit: 2 }).count, 2)

  const exported = audit.export({ format: 'json', type: 'svc.event' })
  assert.equal(exported.count, 2)
  assert.equal(audit.export({ format: 'jsonl' }).format, 'jsonl')
  assert.equal(audit.prune().pruned, 0)

  // The service pins its storage path: read calls cannot be redirected.
  const other = join(dir, 'other.jsonl')
  assert.equal(audit.export({ path: other, format: 'json' }).count, 2)
  assert.equal(audit.tail({ path: other, limit: 1 }).count, 1)
  assert.throws(() => audit.append({}), /type is required/)
  assert.throws(() => audit.tail('nope'), /tail expects/)
  assert.throws(() => audit.export('json'), /export options must be an object/)
})

test('concurrent cross-process appends keep one valid hash chain', async (t) => {
  const { path } = await workspace(t)
  const auditUrl = new URL('../lib/audit.mjs', import.meta.url).href
  const runner = (label) => `import { appendEvent } from ${JSON.stringify(auditUrl)}; appendEvent({ type: 'concurrent', actor: ${JSON.stringify(label)} }, { path: ${JSON.stringify(path)} });`
  await Promise.all(Array.from({ length: 4 }, (_, i) => execFileAsync(
    process.execPath,
    ['--input-type=module', '-e', runner(`worker-${i}`)],
  )))

  const verdict = verifyLog({ path })
  assert.equal(verdict.ok, true)
  assert.equal(verdict.count, 4)
  const lines = await readLines(path)
  assert.deepEqual(lines.map((r) => r.seq), [1, 2, 3, 4])
  for (let i = 1; i < lines.length; i += 1) {
    assert.equal(lines[i].prev, lines[i - 1].hash)
  }
})
