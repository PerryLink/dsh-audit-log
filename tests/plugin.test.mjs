import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { apply, name, inject, TOOL_NAMES } from '../index.js'
import { hashDetail } from '../lib/audit.mjs'

// The DSH tool subsystem accepts a documented JSON Schema subset for output
// schemas: one scalar `type` per node, object properties/required/
// additionalProperties, array items, scalar enum/const, and exact-one oneOf.
// These helpers mirror that subset so a schema drift fails in unit tests.
const SUPPORTED_SCHEMA_KEYS = new Set([
  'type', 'oneOf', 'properties', 'required', 'additionalProperties', 'items',
  'enum', 'const', 'description', 'title', 'default', 'examples',
])
const SCALAR_TYPES = new Set(['object', 'array', 'string', 'number', 'integer', 'boolean', 'null'])

function assertSupportedSchema(schema, path = 'schema') {
  assert.ok(schema !== null && typeof schema === 'object' && !Array.isArray(schema), `${path} must be an object`)
  for (const key of Object.keys(schema)) {
    assert.ok(SUPPORTED_SCHEMA_KEYS.has(key), `${path} uses unsupported keyword "${key}"`)
  }
  if (schema.type !== undefined) {
    assert.ok(SCALAR_TYPES.has(schema.type), `${path}.type must be one scalar type`)
  }
  if (schema.oneOf !== undefined) {
    assert.ok(Array.isArray(schema.oneOf) && schema.oneOf.length >= 2, `${path}.oneOf needs at least two branches`)
    schema.oneOf.forEach((branch, index) => assertSupportedSchema(branch, `${path}.oneOf[${index}]`))
  }
  if (schema.properties !== undefined) {
    assert.equal(schema.type, 'object', `${path}.properties requires type object`)
    for (const [key, child] of Object.entries(schema.properties)) {
      assertSupportedSchema(child, `${path}.properties.${key}`)
    }
  }
  if (schema.items !== undefined) {
    assert.equal(schema.type, 'array', `${path}.items requires type array`)
    assertSupportedSchema(schema.items, `${path}.items`)
  }
  if (schema.required !== undefined) {
    assert.ok(Array.isArray(schema.required))
    for (const key of schema.required) {
      assert.ok(schema.properties && key in schema.properties, `${path}.required names undeclared property "${key}"`)
    }
  }
  if (schema.enum !== undefined) {
    assert.ok(Array.isArray(schema.enum) && schema.enum.length > 0)
    for (const item of schema.enum) {
      assert.ok(item === null || ['string', 'number', 'boolean'].includes(typeof item), `${path}.enum must be scalar`)
    }
  }
}

function validateValue(schema, value, path = 'value') {
  if (schema.oneOf !== undefined) {
    let matched = 0
    for (const branch of schema.oneOf) {
      try {
        validateValue(branch, value, path)
        matched += 1
      } catch { /* try the next branch */ }
    }
    assert.equal(matched, 1, `${path} must match exactly one oneOf branch`)
    return
  }
  if (schema.enum !== undefined) assert.ok(schema.enum.includes(value), `${path} must be one of ${JSON.stringify(schema.enum)}`)
  if (schema.const !== undefined) assert.deepEqual(value, schema.const, `${path} must equal const`)
  if (schema.type !== undefined) {
    switch (schema.type) {
      case 'object':
        assert.ok(value !== null && typeof value === 'object' && !Array.isArray(value), `${path} must be an object`)
        break
      case 'array':
        assert.ok(Array.isArray(value), `${path} must be an array`)
        break
      case 'string':
        assert.equal(typeof value, 'string', `${path} must be a string`)
        break
      case 'integer':
        assert.ok(Number.isInteger(value), `${path} must be an integer`)
        break
      case 'number':
        assert.ok(typeof value === 'number' && Number.isFinite(value), `${path} must be a number`)
        break
      case 'boolean':
        assert.equal(typeof value, 'boolean', `${path} must be a boolean`)
        break
      case 'null':
        assert.equal(value, null, `${path} must be null`)
        break
      default:
        assert.fail(`${path} has unknown type ${schema.type}`)
    }
  }
  if (schema.type === 'object') {
    if (schema.required) {
      for (const key of schema.required) assert.ok(key in value, `${path}.${key} is required`)
    }
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(value)) {
        assert.ok(schema.properties && key in schema.properties, `${path}.${key} is not declared`)
      }
    }
    if (schema.properties) {
      for (const [key, child] of Object.entries(schema.properties)) {
        if (key in value && value[key] !== undefined) validateValue(child, value[key], `${path}.${key}`)
      }
    }
  }
  if (schema.type === 'array' && schema.items) {
    value.forEach((item, index) => validateValue(schema.items, item, `${path}[${index}]`))
  }
}

async function workspace(t) {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-audit-log-plugin-'))
  t.after(async () => { await rm(dir, { recursive: true, force: true }) })
  return { dir, path: join(dir, 'audit', 'audit.jsonl') }
}

function mockContext() {
  const tools = new Map()
  const provided = new Map()
  const effects = []
  const listeners = []
  const ctx = {
    tools: {
      register(tool) {
        tools.set(tool.name, tool)
        return () => { tools.delete(tool.name) }
      },
    },
    provide(serviceName, value) {
      provided.set(serviceName, value)
      return () => { provided.delete(serviceName) }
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
  return { ctx, tools, provided, effects, listeners }
}

async function callTool(tool, args = {}, exec) {
  assertSupportedSchema(tool.parameters, `${tool.name}.parameters`)
  assertSupportedSchema(tool.output.schema, `${tool.name}.output.schema`)
  assert.equal(typeof tool.description, 'string')
  const value = await tool.execute(args, exec)
  assert.ok(value !== null && typeof value === 'object' && !Array.isArray(value), `${tool.name} output must be an object`)
  validateValue(tool.output.schema, value)
  const blocks = tool.output.render(args, value)
  assert.ok(Array.isArray(blocks) && blocks.length > 0, `${tool.name} render must return content blocks`)
  for (const block of blocks) assert.equal(block.type, 'text')
  const text = blocks.map((block) => block.text).join('\n')
  assert.equal(typeof text, 'string')
  return { value, text }
}

function toolOf(mock, toolName) {
  const tool = mock.tools.get(toolName)
  assert.ok(tool, `tool ${toolName} must be registered`)
  return tool
}

function setup(t, config = {}) {
  const mock = mockContext()
  apply(mock.ctx, config)
  return mock
}

// ---------------------------------------------------------------------------

test('apply provides ctx.auditLog, registers the four tools and cleans up', async (t) => {
  const { path } = await workspace(t)
  const mock = setup(t, { path })
  assert.equal(name, 'dsh-audit-log')
  assert.deepEqual(inject, ['tools'])

  const service = mock.provided.get('auditLog')
  assert.ok(service, 'ctx.auditLog service must be provided')
  assert.equal(service.path, path)
  assert.equal(typeof service.append, 'function')
  assert.equal(typeof service.verify, 'function')
  assert.equal(typeof service.export, 'function')
  assert.equal(typeof service.tail, 'function')

  assert.deepEqual([...mock.tools.keys()], [...TOOL_NAMES])
  for (const tool of mock.tools.values()) {
    assert.equal(typeof tool.description, 'string')
    assert.ok(tool.description.length > 20)
    assertSupportedSchema(tool.parameters, `${tool.name}.parameters`)
    assertSupportedSchema(tool.output.schema, `${tool.name}.output.schema`)
    assert.equal(typeof tool.output.render, 'function')
    assert.equal(typeof tool.execute, 'function')
  }
  assert.equal(mock.effects.length, 2)
  assert.deepEqual(mock.listeners.map(listener => listener.eventName).sort(), [
    'checkpoint/restore',
    'cua/operation-submit',
    'internal/dispatch',
    'research-report/after-seal',
    'user-questions/request',
  ])
  assert.equal(mock.listeners.find(listener => listener.eventName === 'internal/dispatch').options?.global, true)
  assert.match(mock.effects[0].label, /dsh-audit-log/)
  mock.effects[0].cleanup()
  assert.equal(mock.tools.size, 0)
})

test('audit_log_append and audit_log_verify work through tools and derive session/actor', async (t) => {
  const { path } = await workspace(t)
  const mock = setup(t, { path })
  const append = toolOf(mock, 'audit_log_append')
  const verify = toolOf(mock, 'audit_log_verify')
  const tail = toolOf(mock, 'audit_log_tail')

  const exec = { agent: { session: { id: 'sess-42' } } }
  const first = await callTool(append, {
    type: 'tool.call',
    tool: 'read',
    target: '/tmp/x',
    outcome: 'success',
    detail: { path: '/tmp/x' },
    evidence: { ok: true },
  }, exec)
  assert.equal(first.value.ok, true)
  assert.equal(first.value.seq, 1)
  assert.match(first.value.hash, /^[0-9a-f]{64}$/)
  assert.equal('prev' in first.value, false)
  assert.equal(first.value.pruned, 0)
  assert.match(first.text, /seq 1/)
  assert.match(first.text, new RegExp(first.value.hash))

  const stored = JSON.parse((await readFile(path, 'utf8')).trim().split('\n')[0])
  assert.equal(stored.sessionId, 'sess-42')
  assert.equal(stored.actor, 'agent')
  assert.equal(stored.type, 'tool.call')
  assert.equal(stored.detail, undefined)
  assert.equal(stored.detailHash, hashDetail({ path: '/tmp/x' }))
  assert.deepEqual(stored.evidence, { ok: true })

  const second = await callTool(append, {
    type: 'policy.deny',
    actor: 'guard',
    sessionId: 'other-session',
    target: 'bash',
    outcome: 'denied',
  })
  assert.equal(second.value.ok, true)
  assert.equal(second.value.seq, 2)
  assert.equal(second.value.prev, first.value.hash)

  const verdict = await callTool(verify, {})
  assert.equal(verdict.value.ok, true)
  assert.equal(verdict.value.valid, true)
  assert.equal(verdict.value.count, 2)
  assert.equal(verdict.value.head.seq, 2)
  assert.equal(verdict.value.head.hash, second.value.hash)
  assert.equal('anchor' in verdict.value, false)
  assert.equal('firstBad' in verdict.value, false)
  assert.match(verdict.text, /audit_log_verify: valid \(2 records/)

  const one = await callTool(tail, { limit: 1 })
  assert.equal(one.value.count, 1)
  assert.equal(one.value.total, 2)
  assert.equal(one.value.events[0].seq, 2)
  assert.match(one.text, /"seq":2/)

  const all = await callTool(tail, {})
  assert.equal(all.value.count, 2)
})

test('audit_log_verify reports an empty log as valid and a tampered log as invalid', async (t) => {
  {
    const { path } = await workspace(t)
    const mock = setup(t, { path })
    const verify = toolOf(mock, 'audit_log_verify')
    const empty = await callTool(verify, {})
    assert.equal(empty.value.ok, true)
    assert.equal(empty.value.valid, true)
    assert.equal(empty.value.count, 0)
    assert.match(empty.text, /empty log/)
  }
  {
    const { path } = await workspace(t)
    const mock = setup(t, { path })
    const append = toolOf(mock, 'audit_log_append')
    const verify = toolOf(mock, 'audit_log_verify')
    const first = await callTool(append, { type: 'a', outcome: 'success' })
    await callTool(append, { type: 'b', outcome: 'success' })
    const lines = (await readFile(path, 'utf8')).trim().split('\n').map((line) => JSON.parse(line))
    lines[0].outcome = 'tampered'
    await writeFile(path, `${lines.map((line) => JSON.stringify(line)).join('\n')}\n`)

    const verdict = await callTool(verify, {})
    assert.equal(verdict.value.ok, false)
    assert.equal(verdict.value.valid, false)
    assert.equal(verdict.value.count, 0)
    assert.equal(verdict.value.firstBad.index, 0)
    assert.equal(verdict.value.firstBad.line, 1)
    assert.equal(verdict.value.firstBad.seq, 1)
    assert.equal(verdict.value.firstBad.id, first.value.id)
    assert.equal(verdict.value.firstBad.reason, 'hash-mismatch')
    assert.match(verdict.text, /INVALID/)
    assert.match(verdict.text, /hash-mismatch/)
  }
})

test('audit_log_append redacts secrets in tool calls and rejects invalid evidence', async (t) => {
  const { path } = await workspace(t)
  const mock = setup(t, { path, maxEvidenceBytes: 512, maxEntries: 2 })
  const append = toolOf(mock, 'audit_log_append')
  const tail = toolOf(mock, 'audit_log_tail')
  const exportTool = toolOf(mock, 'audit_log_export')

  const rawToken = 'ghp_' + 'q'.repeat(36)
  const detailMarker = 'tool-detail-marker-3c2b1a'
  const result = await callTool(append, {
    type: 'tool.call',
    actor: 'agent',
    target: `https://api.example.com/x?token=${rawToken}`,
    outcome: 'success',
    detail: { marker: detailMarker },
    evidence: {
      authorization: `Bearer ${rawToken}`,
      note: `api_key=${rawToken}`,
      benign: 'tool=read outcome=success',
    },
  })
  assert.equal(result.value.ok, true)

  const raw = await readFile(path, 'utf8')
  assert.equal(raw.includes(rawToken), false)
  assert.equal(raw.includes(detailMarker), false)
  assert.ok(raw.includes('[REDACTED]'))
  const stored = JSON.parse(raw.trim())
  assert.equal(stored.evidence.authorization, '[REDACTED]')
  assert.equal(stored.evidence.note, 'api_key=[REDACTED]')
  assert.equal(stored.evidence.benign, 'tool=read outcome=success')

  const exported = await callTool(exportTool, { format: 'jsonl' })
  const tailed = await callTool(tail, { limit: 5 })
  for (const text of [exported.text, tailed.text]) {
    assert.equal(text.includes(rawToken), false)
    assert.equal(text.includes(detailMarker), false)
    assert.match(text, /\[REDACTED\]/)
  }

  const missingType = await callTool(append, {})
  assert.equal(missingType.value.ok, false)
  assert.match(missingType.value.error, /type is required/)
  assert.match(missingType.text, /audit_log_append failed/)
  assert.equal((await callTool(toolOf(mock, 'audit_log_verify'), {})).value.count, 1)

  const tooLarge = await callTool(append, { type: 'x', evidence: { blob: 'a'.repeat(1024) } })
  assert.equal(tooLarge.value.ok, false)
  assert.match(tooLarge.value.error, /maxEvidenceBytes/)
  assert.equal((await callTool(toolOf(mock, 'audit_log_verify'), {})).value.count, 1)
})

test('audit_log_export supports JSONL/JSON, type/time filters, SIEM fields and limits', async (t) => {
  const { path } = await workspace(t)
  const mock = setup(t, { path })
  const append = toolOf(mock, 'audit_log_append')
  const exportTool = toolOf(mock, 'audit_log_export')

  const first = await callTool(append, { type: 'tool.call', actor: 'agent', tool: 'read', target: '/w/a', outcome: 'success', evidence: { ok: true } })
  const second = await callTool(append, { type: 'policy.deny', actor: 'policy', tool: 'bash', target: 'rm -rf /', outcome: 'denied' })
  const third = await callTool(append, { type: 'tool.call', actor: 'agent', tool: 'write', target: '/w/b', outcome: 'failure' })

  const all = await callTool(exportTool, {})
  assert.equal(all.value.ok, true)
  assert.equal(all.value.format, 'jsonl')
  assert.equal(all.value.count, 3)
  assert.equal(all.value.total, 3)
  assert.equal(all.value.truncated, false)
  assert.equal(all.value.siem, false)
  const parsed = all.text.trim().split('\n').map((line) => JSON.parse(line))
  assert.deepEqual(parsed.map((r) => r.seq), [1, 2, 3])
  assert.equal(parsed[0].hash, first.value.hash)

  const asJson = await callTool(exportTool, { format: 'json', type: 'tool.call' })
  assert.equal(asJson.value.format, 'json')
  assert.equal(asJson.value.count, 2)
  assert.equal(JSON.parse(asJson.text).length, 2)

  const byTypes = await callTool(exportTool, { types: ['policy.deny'] })
  assert.equal(byTypes.value.count, 1)
  assert.equal(JSON.parse(byTypes.text.trim()).type, 'policy.deny')

  const windowed = await callTool(exportTool, { from: first.value.ts, to: third.value.ts })
  assert.equal(windowed.value.count, 3)
  const future = await callTool(exportTool, { from: new Date(Date.parse(third.value.ts) + 60_000).toISOString() })
  assert.equal(future.value.count, 0)
  assert.equal(future.text, '(no matching events)')

  const siem = await callTool(exportTool, { siem: true, format: 'json' })
  const events = JSON.parse(siem.text)
  assert.equal(events.length, 3)
  assert.equal(events[0]['event.action'], 'tool.call')
  assert.equal(events[0]['event.outcome'], 'success')
  assert.equal(events[0]['event.id'], first.value.id)
  assert.equal(events[0]['user.name'], 'agent')
  assert.equal(events[0]['audit.hash'], first.value.hash)
  assert.equal(events[1]['event.action'], 'policy.deny')
  assert.equal(events[1]['event.outcome'], 'denied')
  assert.ok('@timestamp' in events[0])
  assert.ok('audit.prev_hash' in events[0])

  const limited = await callTool(exportTool, { limit: 1 })
  assert.equal(limited.value.count, 1)
  assert.equal(limited.value.total, 3)
  assert.equal(limited.value.truncated, true)

  const invalid = await callTool(exportTool, { format: 'xml' })
  assert.equal(invalid.value.ok, false)
  assert.match(invalid.value.error, /format must be/)
  assert.match(invalid.text, /audit_log_export failed/)
})

test('audit_log_tail reports corrupt JSON as a tool error', async (t) => {
  const { path } = await workspace(t)
  const mock = setup(t, { path })
  const append = toolOf(mock, 'audit_log_append')
  const tail = toolOf(mock, 'audit_log_tail')
  await callTool(append, { type: 'a' })
  await writeFile(path, `${await readFile(path, 'utf8')}not-json\n`)

  const failed = await callTool(tail, { limit: 5 })
  assert.equal(failed.value.ok, false)
  assert.match(failed.value.error, /not valid JSON/)
  assert.match(failed.text, /audit_log_tail failed/)
})

test('exportLimit config bounds the default export size', async (t) => {
  const { path } = await workspace(t)
  const mock = setup(t, { path, exportLimit: 2 })
  const append = toolOf(mock, 'audit_log_append')
  const exportTool = toolOf(mock, 'audit_log_export')
  for (let i = 0; i < 4; i += 1) await callTool(append, { type: 'n', target: `t${i}` })

  const defaulted = await callTool(exportTool, {})
  assert.equal(defaulted.value.count, 2)
  assert.equal(defaulted.value.total, 4)
  assert.equal(defaulted.value.truncated, true)

  const unlimited = await callTool(exportTool, { limit: 0 })
  assert.equal(unlimited.value.count, 4)
  assert.equal(unlimited.value.truncated, false)
})

test('manifest, bundle patch and default path are coherent', async (t) => {
  const pkgUrl = new URL('../package.json', import.meta.url)
  const pkg = JSON.parse(await readFile(pkgUrl, 'utf8'))
  assert.equal(pkg.name, 'dsh-audit-log')
  assert.equal(pkg.version, '0.3.7')
  assert.equal(pkg.license, 'Apache-2.0')
  assert.equal(pkg.type, 'module')
  assert.equal(pkg.main, './index.js')
  assert.deepEqual(pkg.dsh, { manifestVersion: 1, bundle: { patch: './cordis.patch.yml' }, capabilities: ['tools:register', 'fs:read', 'fs:write'] })
  assert.equal(pkg.engines.node, '^24.22.3 || >=26.13.1')
  assert.equal(pkg.engines.dsh, '>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0')
  assert.match(pkg.scripts.test, /node --test/)
  for (const file of ['index.js', 'cordis.patch.yml', 'README.md', 'LICENSE', 'lib/audit.mjs']) {
    assert.ok(existsSync(fileURLToPath(new URL(`../${file}`, import.meta.url))), `${file} must exist`)
  }

  const patch = await readFile(new URL('../cordis.patch.yml', import.meta.url), 'utf8')
  assert.match(patch, /id: perrylink-audit-log/)
  assert.match(patch, /name: dsh-audit-log/)
  assert.match(patch, /maxEntries: 10000/)

  const oldHome = process.env.DSH_HOME
  process.env.DSH_HOME = '/tmp/dsh-audit-log-home-probe'
  try {
    const mock = mockContext()
    apply(mock.ctx)
    assert.equal(
      mock.provided.get('auditLog').path.replace(/\\/g, '/').endsWith('/tmp/dsh-audit-log-home-probe/audit-log/audit.jsonl'),
      true,
    )
  } finally {
    if (oldHome === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = oldHome
  }
})
