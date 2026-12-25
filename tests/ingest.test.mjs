import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { apply } from '../index.js'
import { eventToAuditInput, normalizeEventType } from '../lib/ingest.mjs'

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

test('normalizes legacy and plugin-record event types', () => {
  assert.equal(normalizeEventType('plugin:dsh-permission-rules/decision'), 'permissionRules/decision')
  assert.equal(normalizeEventType('plugin:dsh-permission-rules/network'), 'permissionRules/network')
  assert.equal(normalizeEventType('plugin:dsh-auto-review/verdict'), 'autoReview/verdict')
  assert.equal(normalizeEventType('permissionRules/decision'), 'permissionRules/decision')
})

test('maps permission-rules and auto-review events to audit inputs', () => {
  const decision = eventToAuditInput({ id: 's1' }, {
    seq: 7,
    type: 'plugin:dsh-permission-rules/decision',
    data: { toolName: 'bash', action: 'ask', outcome: 'ask', ruleId: 'r1', reason: 'outside workspace', source: '/w/rules.yaml', cwd: '/w' },
  })
  assert.equal(decision.type, 'permission-rules.decision')
  assert.equal(decision.actor, 'dsh-permission-rules')
  assert.equal(decision.tool, 'bash')
  assert.equal(decision.target, 'r1')
  assert.equal(decision.outcome, 'ask')
  assert.equal(decision.detail.sourceSeq, 7)
  const network = eventToAuditInput({ id: 's1' }, {
    seq: 8,
    type: 'permissionRules/network',
    data: { kind: 'block', tool: 'bash', attributed: true, domain: 'example.com', port: 443, action: 'deny', mode: 'deny-all', matched: true, source: '/w/rules.yaml', time: 1 },
  })
  assert.equal(network.type, 'permission-rules.network')
  assert.equal(network.target, 'example.com:443')
  assert.equal(network.outcome, 'deny')
  const verdict = eventToAuditInput({ id: 's2' }, {
    seq: 1,
    type: 'plugin:dsh-auto-review/verdict',
    data: { toolName: 'bash', decision: 'deny', fallback: 'timeout', riskLevel: 'high', outcome: 'rejected', reviewId: 'rv1' },
  })
  assert.equal(verdict.type, 'auto-review.verdict')
  assert.equal(verdict.target, 'rv1')
  assert.equal(verdict.outcome, 'rejected')
  assert.equal(eventToAuditInput({ id: 's2' }, { seq: 2, type: 'unknown/type', data: {} }), null)
})

test('auto-ingests known session events, deduplicates by seq and verifies the chain', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-audit-log-ingest-'))
  t.after(async () => { await rm(dir, { recursive: true, force: true }) })
  const path = join(dir, 'audit', 'audit.jsonl')
  const mock = mockContext()
  apply(mock.ctx, { path, autoIngest: true })
  assert.deepEqual(mock.listeners.map(listener => listener.eventName).sort(), [
    'checkpoint/restore',
    'cua/operation-submit',
    'internal/dispatch',
    'research-report/after-seal',
    'user-questions/request',
  ])
  const handler = mock.listeners.find(listener => listener.eventName === 'internal/dispatch').handler
  const dispatch = (session, event) => handler(undefined, 'session/event', [session, event])
  dispatch({ id: 's1' }, {
    seq: 1,
    type: 'permissionRules/decision',
    data: { toolName: 'bash', action: 'ask', outcome: 'ask', ruleId: 'r1', reason: 'outside workspace', source: '/w/rules.yaml', cwd: '/w' },
  })
  dispatch({ id: 's1' }, {
    seq: 1,
    type: 'permissionRules/decision',
    data: { toolName: 'bash', action: 'ask', outcome: 'ask', ruleId: 'r1', reason: 'outside workspace', source: '/w/rules.yaml', cwd: '/w' },
  })
  dispatch({ id: 's1' }, {
    seq: 2,
    type: 'plugin:dsh-permission-rules/network',
    data: { kind: 'block', tool: 'bash', attributed: true, domain: 'example.com', port: 443, action: 'deny', mode: 'deny-all', matched: true, source: '/w/rules.yaml', time: 1 },
  })
  dispatch({ id: 's2' }, {
    seq: 1,
    type: 'plugin:dsh-auto-review/verdict',
    data: { toolName: 'bash', decision: 'deny', fallback: 'timeout', riskLevel: 'high', outcome: 'rejected', reviewId: 'rv1' },
  })
  dispatch({ id: 's2' }, { seq: 2, type: 'unknown/type', data: {} })
  dispatch({ id: 's2' }, { seq: 3, type: 'session/event', data: null })

  const service = mock.provided.get('auditLog')
  const { count, events } = service.tail(20)
  assert.equal(count, 3)
  assert.deepEqual(events.map(event => event.type), [
    'permission-rules.decision',
    'permission-rules.network',
    'auto-review.verdict',
  ])
  assert.equal(events[0].outcome, 'ask')
  assert.equal(events[1].target, 'example.com:443')
  assert.equal(events[2].actor, 'dsh-auto-review')
  assert.equal(service.verify().ok, true)
})

test('autoIngest: false leaves the event stream unobserved', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-audit-log-ingest-off-'))
  t.after(async () => { await rm(dir, { recursive: true, force: true }) })
  const mock = mockContext()
  apply(mock.ctx, { path: join(dir, 'audit', 'audit.jsonl'), autoIngest: false })
  assert.equal(mock.listeners.length, 0)
  assert.equal(mock.effects.length, 1)
})
