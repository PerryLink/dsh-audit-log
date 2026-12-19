import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { apply } from '../index.js'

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

test('Trust Suite closure: 0.3.x permission-rules and auto-review session events are hash-chained', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-audit-log-trust-suite-'))
  t.after(async () => { await rm(dir, { recursive: true, force: true }) })
  const path = join(dir, 'audit', 'audit.jsonl')
  const mock = mockContext()
  apply(mock.ctx, { path, autoIngest: true })

  const listener = mock.listeners.find(entry => entry.eventName === 'internal/dispatch')
  assert.ok(listener, 'automatic ingestion listener must be registered')
  assert.equal(listener.options?.global, true)
  const dispatch = (session, event) => listener.handler(undefined, 'session/event', [session, event])

  // These payload shapes mirror the 0.3.x plugin-record session events emitted
  // by dsh-permission-rules and dsh-auto-review. They are simulated dispatch
  // events, not a live GUI session.
  dispatch({ id: 'sess-trust' }, {
    seq: 10,
    type: 'plugin:dsh-permission-rules/decision',
    data: {
      toolName: 'write',
      callId: 'call-1',
      source: '/workspace/rules.yaml',
      action: 'ask',
      outcome: 'ask',
      cwd: '/workspace',
      ruleIndex: 0,
      ruleId: 'rule-1',
      reason: 'write outside the workspace requires approval',
      policyHash: 'abc123',
    },
  })
  dispatch({ id: 'sess-trust' }, {
    seq: 11,
    type: 'plugin:dsh-auto-review/verdict',
    data: {
      reviewId: 'rv-1',
      toolName: 'bash',
      durationMs: 12,
      decision: 'deny',
      riskLevel: 'high',
      fallback: 'timeout',
      error: 'reviewer timed out',
      outcome: 'rejected',
    },
  })
  dispatch({ id: 'sess-trust' }, {
    seq: 12,
    type: 'plugin:dsh-auto-review/verdict',
    data: {
      reviewId: 'rv-2',
      toolName: 'read',
      durationMs: 4,
      decision: 'allow',
      outcome: 'allowed-once',
    },
  })
  // Other auto-review record kinds are session records but are not part of
  // the audit-log/inbox mapping contract.
  dispatch({ id: 'sess-trust' }, {
    seq: 13,
    type: 'plugin:dsh-auto-review/rejection',
    data: { toolName: 'bash', outcome: 'rejected' },
  })

  const service = mock.provided.get('auditLog')
  const { count, events } = service.tail(20)
  assert.equal(count, 3)
  assert.deepEqual(events.map(event => event.type), [
    'permission-rules.decision',
    'auto-review.verdict',
    'auto-review.verdict',
  ])
  assert.equal(events[0].outcome, 'ask')
  assert.equal(events[0].target, 'rule-1')
  assert.equal(events[1].outcome, 'rejected')
  assert.equal(events[2].outcome, 'allowed-once')
  assert.equal(events[1].target, 'rv-1')
  assert.equal(typeof events[1].detailHash, 'string')

  const verdict = service.verify()
  assert.equal(verdict.ok, true)
  assert.equal(verdict.valid, true)
  assert.equal(verdict.count, 3)
})
