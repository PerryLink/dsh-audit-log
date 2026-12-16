import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createAuditLog } from '../lib/audit.mjs'

const cli = fileURLToPath(new URL('../bin/dsh-audit-log.mjs', import.meta.url))

async function scratch() {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-audit-cli-'))
  return { dir, path: join(dir, 'audit.jsonl'), async dispose() { await rm(dir, { recursive: true, force: true }) } }
}

function run(args) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' })
}

test('CLI verify, export, tail and prune operate on the same chain', async () => {
  const s = await scratch()
  try {
    const log = createAuditLog({ path: s.path })
    log.append({ type: 'test.one', actor: 'cli' })
    log.append({ type: 'test.two', actor: 'cli' })

    const verify = run(['verify', '--path', s.path])
    assert.equal(verify.status, 0, verify.stderr)
    assert.equal(JSON.parse(verify.stdout).ok, true)

    const exported = run(['export', '--path', s.path, '--format', 'json', '--type', 'test.one'])
    assert.equal(exported.status, 0, exported.stderr)
    const rows = JSON.parse(exported.stdout)
    assert.equal(rows.length, 1)
    assert.equal(rows[0].type, 'test.one')

    const tail = run(['tail', '--path', s.path, '--limit', '1'])
    assert.equal(tail.status, 0, tail.stderr)
    assert.equal(JSON.parse(tail.stdout).events.length, 1)

    const prune = run(['prune', '--path', s.path, '--max-entries', '1'])
    assert.equal(prune.status, 0, prune.stderr)
    assert.equal(JSON.parse(prune.stdout).kept, 1)
  } finally {
    await s.dispose()
  }
})

test('CLI verify exits non-zero for a tampered chain', async () => {
  const s = await scratch()
  try {
    const log = createAuditLog({ path: s.path })
    log.append({ type: 'test.tamper', actor: 'cli' })
    const { readFile, writeFile } = await import('node:fs/promises')
    const text = await readFile(s.path, 'utf8')
    await writeFile(s.path, text.replace('test.tamper', 'test.tampered'), 'utf8')
    const result = run(['verify', '--path', s.path])
    assert.notEqual(result.status, 0)
    assert.equal(JSON.parse(result.stdout).ok, false)
  } finally {
    await s.dispose()
  }
})
