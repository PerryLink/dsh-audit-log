#!/usr/bin/env node
/**
 * Standalone operations CLI for dsh-audit-log.
 *
 * This is deliberately not a DSH tool: it lets an operator verify, export,
 * tail or prune the local hash-chained log without starting a model session.
 *
 * Usage:
 *   dsh-audit-log verify  [--path <file>] [--home <dir>]
 *   dsh-audit-log export  [--format jsonl|json] [--from <iso>] [--to <iso>]
 *                         [--type <type>] [--siem] [--limit <n>] [--out <file>]
 *   dsh-audit-log tail    [--limit <n>] [--path <file>] [--home <dir>]
 *   dsh-audit-log prune   [--max-entries <n>] [--retention-days <n>]
 *                         [--path <file>] [--home <dir>]
 */

import { readFile, writeFile } from 'node:fs/promises'
import { createAuditLog } from '../lib/audit.mjs'

const argv = process.argv.slice(2)
const command = argv.shift() ?? 'help'
const options = {}
for (let i = 0; i < argv.length; i += 1) {
  const arg = argv[i]
  if (arg === '--siem') {
    options.siem = true
    continue
  }
  if (arg === '--help' || arg === '-h') {
    options.help = true
    continue
  }
  if (!arg.startsWith('--')) throw new Error(`unexpected argument: ${arg}`)
  const key = arg.slice(2).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())
  const value = argv[i + 1]
  if (value === undefined || value.startsWith('--')) throw new Error(`missing value for ${arg}`)
  options[key] = value
  i += 1
}

const integer = (value, name) => {
  if (value === undefined) return undefined
  const number = Number(value)
  if (!Number.isInteger(number) || number < 0) throw new Error(`${name} must be a non-negative integer`)
  return number
}

function usage() {
  console.log(`Usage: dsh-audit-log <command> [options]

Commands:
  verify    verify chain, retained anchor and tail head
  export    export filtered events (jsonl/json, optional --siem)
  tail      show the most recent events
  prune     apply max-entries / retention-days retention now

Common options:
  --path <file>          audit log path (default: $DSH_HOME/audit-log/audit.jsonl)
  --home <dir>           DSH_HOME used for the default path
  --format jsonl|json    export format
  --from/--to <iso>      closed ts range for export
  --type <type>          exact event type for export
  --limit <n>            export/tail limit
  --siem                 export ECS-style flattened fields
  --out <file>           write export data to a file instead of stdout
  --max-entries <n>      retention max entries (prune)
  --retention-days <n>   retention days (prune)`)
}

export async function main() {
  if (options.help || command === 'help' || command === '--help') {
    usage()
    return 0
  }
  const log = createAuditLog({
    path: options.path,
    home: options.home,
    maxEntries: integer(options.maxEntries, 'max-entries'),
    retentionDays: integer(options.retentionDays, 'retention-days'),
    exportLimit: integer(options.limit, 'limit'),
  })

  if (command === 'verify') {
    const result = log.verify()
    console.log(JSON.stringify(result, null, 2))
    return result.ok ? 0 : 1
  }
  if (command === 'tail') {
    const result = log.tail(integer(options.limit, 'limit') ?? 20)
    console.log(JSON.stringify(result, null, 2))
    return 0
  }
  if (command === 'prune') {
    const result = log.prune()
    console.log(JSON.stringify(result, null, 2))
    return 0
  }
  if (command === 'export') {
    const result = log.export({
      format: options.format ?? 'jsonl',
      from: options.from,
      to: options.to,
      type: options.type,
      siem: options.siem === true,
      limit: integer(options.limit, 'limit'),
    })
    if (options.out !== undefined) {
      await writeFile(options.out, result.data, 'utf8')
      const { data: _data, ...summary } = result
      console.log(JSON.stringify({ ...summary, out: options.out }, null, 2))
    } else {
      process.stdout.write(result.data)
    }
    return 0
  }
  throw new Error(`unknown command: ${command}`)
}

try {
  process.exitCode = await main()
} catch (error) {
  console.error(`dsh-audit-log: ${error instanceof Error ? error.message : String(error)}`)
  process.exitCode = 1
}
