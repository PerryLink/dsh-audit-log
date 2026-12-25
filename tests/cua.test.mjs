import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { apply } from '../index.js'
import {
  createCuaApprovalObserver,
  createCuaOperationListener,
  cuaOperationToAuditInput,
  describeCuaApproval,
} from '../lib/cua.mjs'

const SECRET = 'sk-CUA-SECRET-INPUT-000000000000'

function mockContext() {
  const tools = new Map()
  const provided = new Map()
  const listeners = []
  const effects = []
  const ctx = {
    tools: {
      register(tool) {
        tools.set(tool.name, tool)
        return () => { tools.delete(tool.name) }
      },
    },
    provide(name, value) {
      provided.set(name, value)
      return () => { provided.delete(name) }
    },
    effect(fn, label) {
      const cleanup = fn()
      effects.push({ label, cleanup })
      return () => { if (typeof cleanup === 'function') cleanup() }
    },
    on(eventName, handler, options) {
      listeners.push({ eventName, handler, options })
      return () => {
        const index = listeners.findIndex(listener => listener.handler === handler)
        if (index >= 0) listeners.splice(index, 1)
      }
    },
  }
  return { ctx, tools, provided, listeners, effects }
}

function memoryAuditLog() {
  const records = []
  return { records, append(event) { records.push(event); return { ...event, seq: records.length } } }
}

async function workspace(t) {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-audit-log-cua-'))
  t.after(async () => { await rm(dir, { recursive: true, force: true }) })
  return join(dir, 'audit', 'audit.jsonl')
}

function operationEvent(finished, overrides = {}) {
  return {
    sessionId: 'sess-cua-1',
    method: 'typeText',
    target: { appId: 'app-1', appName: 'Editor', windowId: 'win-1' },
    useSystemInput: false,
    finished,
    // Fields the bridge must never copy: input text and screenshot bytes.
    input: { type: 'text', text: SECRET },
    screenshot: SECRET,
    ...overrides,
  }
}

function approvalRequest(overrides = {}) {
  return {
    agent: { session: { id: 'sess-cua-1' } },
    questions: [{
      id: 'cua-app-access',
      question: `Allow computer use to control SecretApp? ${SECRET}`,
      detail: `Secret detail ${SECRET}`,
      options: [
        { label: 'Allow for this session' },
        { label: 'Deny' },
        { label: 'Always allow' },
        { label: 'Always deny' },
      ],
      intent: {
        kind: 'approval',
        approve: 'Allow for this session',
        reject: 'Deny',
        remember: { approve: 'Always allow', reject: 'Always deny' },
        subject: { name: '1Password' },
      },
    }],
    ...overrides,
  }
}

test('maps a settled CUA operation without copying input or screenshots', () => {
  const input = cuaOperationToAuditInput(operationEvent(Promise.resolve({ windowId: 'win-1' })),
    { ok: true, windowId: 'win-1' })
  assert.equal(input.type, 'cua.operation')
  assert.equal(input.actor, 'agent')
  assert.equal(input.sessionId, 'sess-cua-1')
  assert.equal(input.tool, 'cua.typeText')
  assert.equal(input.target, 'Editor@win-1')
  assert.equal(input.outcome, 'settled')
  assert.deepEqual(input.evidence, {
    method: 'typeText',
    target: { appId: 'app-1', appName: 'Editor', windowId: 'win-1' },
    useSystemInput: false,
    finished: { settled: true, ok: true, windowId: 'win-1' },
  })
  assert.equal(JSON.stringify(input).includes(SECRET), false)
  const withoutReportedWindow = cuaOperationToAuditInput(operationEvent(Promise.resolve({})), { ok: true })
  assert.deepEqual(withoutReportedWindow.evidence.finished, { settled: true, ok: true })
  assert.equal(withoutReportedWindow.target, 'Editor@win-1')
  assert.equal(cuaOperationToAuditInput({ sessionId: 's', method: 'click' }, { ok: true }).target, undefined)
  assert.equal(cuaOperationToAuditInput({ sessionId: '', method: 'click' }), null)
})

test('CUA operation listener records only after finished resolves or rejects', async () => {
  const auditLog = memoryAuditLog()
  const listener = createCuaOperationListener(auditLog)
  const resolved = Promise.withResolvers()
  listener(operationEvent(resolved.promise))
  assert.equal(auditLog.records.length, 0, 'must wait for finished')
  resolved.resolve({ windowId: 'win-9' })
  await resolved.promise
  await Promise.resolve()
  assert.equal(auditLog.records.length, 1)
  assert.equal(auditLog.records[0].evidence.finished.windowId, 'win-9')
  assert.equal(auditLog.records[0].outcome, 'settled')

  const rejected = Promise.withResolvers()
  listener(operationEvent(rejected.promise, { method: 'paste' }))
  rejected.reject(new Error(`failed while pasting ${SECRET}`))
  await assert.rejects(rejected.promise)
  await Promise.resolve()
  assert.equal(auditLog.records.length, 2)
  assert.equal(auditLog.records[1].outcome, 'failed')
  assert.deepEqual(auditLog.records[1].evidence.finished, { settled: true, ok: false })
  assert.equal(JSON.stringify(auditLog.records).includes(SECRET), false)

  // Malformed events and missing `finished` are ignored silently.
  listener(null)
  listener({ sessionId: 's', method: 'click' })
  assert.equal(auditLog.records.length, 2)
})

test('autoIngest registers CUA listeners and writes hash-chained records', async (t) => {
  const path = await workspace(t)
  const mock = mockContext()
  apply(mock.ctx, { path })
  assert.deepEqual(mock.listeners.map(listener => listener.eventName).sort(), [
    'checkpoint/restore',
    'cua/operation-submit',
    'internal/dispatch',
    'research-report/after-seal',
    'user-questions/request',
  ])
  const approvalListener = mock.listeners.find(listener => listener.eventName === 'user-questions/request')
  assert.equal(approvalListener.options.prepend, true)

  const submit = mock.listeners.find(listener => listener.eventName === 'cua/operation-submit').handler
  const finished = Promise.withResolvers()
  submit(operationEvent(finished.promise))
  finished.resolve({ windowId: 'win-1' })
  await finished.promise
  await Promise.resolve()

  const service = mock.provided.get('auditLog')
  const tail = service.tail(10)
  assert.equal(tail.count, 1)
  assert.equal(tail.events[0].type, 'cua.operation')
  assert.equal(tail.events[0].tool, 'cua.typeText')
  assert.equal(tail.events[0].outcome, 'settled')
  assert.equal(service.verify().ok, true)

  const text = await readFile(path, 'utf8')
  assert.equal(text.includes(SECRET), false)
  assert.equal(text.includes('"input"'), false)
  assert.equal(text.includes('"screenshot"'), false)

  const ingestEffect = mock.effects.find(effect => /CUA ingest/.test(effect.label))
  assert.ok(ingestEffect)
  ingestEffect.cleanup()
  assert.equal(mock.listeners.length, 0)
})

test('approval observer passes through and records only structured approval evidence', async () => {
  const auditLog = memoryAuditLog()
  const observer = createCuaApprovalObserver(auditLog)
  const answer = { answers: [{ id: 'cua-app-access', selected: ['Allow for this session'], custom: SECRET }] }
  let called = 0
  const returned = observer(approvalRequest(), () => {
    called += 1
    return Promise.resolve(answer)
  })
  assert.equal(await returned, answer)
  assert.equal(called, 1)
  assert.equal(auditLog.records.length, 1)
  const approval = auditLog.records[0]
  assert.equal(approval.type, 'cua.approval')
  assert.equal(approval.actor, 'dsh-cua')
  assert.equal(approval.sessionId, 'sess-cua-1')
  assert.equal(approval.target, '1Password')
  assert.equal(approval.outcome, 'approved')
  assert.match(approval.evidence.requestId, /^[0-9a-f-]{36}$/)
  assert.deepEqual(approval.evidence.intent, {
    kind: 'approval',
    questionId: 'cua-app-access',
    subject: '1Password',
    remember: true,
  })
  assert.deepEqual(Object.keys(approval.evidence).sort(), ['intent', 'requestId'])
  assert.equal(JSON.stringify(approval).includes(SECRET), false)
  assert.equal(JSON.stringify(approval).includes('Allow for this session'), false)

  // Persistent allow maps to an approval, but no free-text answer is recorded.
  observer(approvalRequest(), () => Promise.resolve({
    answers: [{ id: 'cua-app-access', selected: ['Always allow'] }],
  }))
  await Promise.resolve()
  assert.equal(auditLog.records[1].outcome, 'approved')

  // Free text or an unknown choice is a refusal, as CUA treats it.
  observer(approvalRequest(), () => Promise.resolve({
    answers: [{ id: 'cua-app-access', selected: [], custom: `please allow ${SECRET}` }],
  }))
  await Promise.resolve()
  assert.equal(auditLog.records[2].outcome, 'rejected')

  // CUA system-input approvals use a different question id.
  const systemRequest = {
    ...approvalRequest(),
    questions: [{
      id: 'cua-system-input',
      question: 'secret question',
      detail: 'secret detail',
      options: [{ label: 'Allow' }, { label: 'Deny' }],
      intent: { kind: 'approval', approve: 'Allow', reject: 'Deny' },
    }],
  }
  observer(systemRequest, () => {
    const error = new Error(`cancelled ${SECRET}`)
    error.code = 'ASK_CANCELLED'
    return Promise.reject(error)
  }).catch((error) => {
    assert.equal(error.code, 'ASK_CANCELLED')
  })
  await Promise.resolve()
  await Promise.resolve()
  assert.equal(auditLog.records[3].outcome, 'cancelled')
  assert.equal(JSON.stringify(auditLog.records).includes(SECRET), false)
})

test('approval observer never answers, vetoes, or fails non-CUA questions', async () => {
  const auditLog = memoryAuditLog()
  const observer = createCuaApprovalObserver(auditLog)
  const otherRequest = {
    ...approvalRequest(),
    questions: [{
      id: 'ask-user',
      question: 'ordinary question',
      intent: { kind: 'approval', approve: 'Yes', reject: 'No' },
    }],
  }
  const answer = { answers: [{ id: 'ask-user', selected: ['Yes'] }] }
  let called = 0
  const returned = observer(otherRequest, () => {
    called += 1
    return Promise.resolve(answer)
  })
  assert.equal(called, 1)
  assert.equal(await returned, answer)
  assert.equal(auditLog.records.length, 0)

  // CUA ids without an approval intent are not CUA approvals.
  assert.equal(describeCuaApproval({
    questions: [{ id: 'cua-app-access', intent: { kind: 'plan-review' } }],
  }), null)
  // The original error object is rethrown unchanged.
  const original = new Error('no answerer')
  original.code = 'NO_PROVIDER'
  await assert.rejects(
    observer(approvalRequest(), () => Promise.reject(original)),
    error => error === original,
  )
  assert.equal(auditLog.records[0].outcome, 'unavailable')
})

test('cuaIngest: false keeps only session-event ingestion; autoIngest: false disables all listeners', async (t) => {
  const pathA = await workspace(t)
  const mockA = mockContext()
  apply(mockA.ctx, { path: pathA, autoIngest: true, cuaIngest: false })
  assert.deepEqual(mockA.listeners.map(listener => listener.eventName).sort(), [
    'checkpoint/restore',
    'internal/dispatch',
    'research-report/after-seal',
  ])
  assert.equal(mockA.effects.length, 2)

  const pathB = await workspace(t)
  const mockB = mockContext()
  apply(mockB.ctx, { path: pathB, autoIngest: false })
  assert.equal(mockB.listeners.length, 0)
  assert.equal(mockB.effects.length, 1)
})
