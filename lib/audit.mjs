/**
 * dsh-audit-log core — append-only JSONL audit log with a sha256 hash chain,
 * retention anchors, best-effort secret redaction, verification and export.
 *
 * Default storage layout (host-local, under $DSH_HOME or ~/.dsh):
 *   <home>/audit-log/audit.jsonl            one JSON record per line
 *   <home>/audit-log/audit.jsonl.state.json anchor + head snapshot
 *   <home>/audit-log/audit.jsonl.lock       cross-process append/prune lock
 *
 * Integrity model:
 *   payload = every record field except `hash`
 *   hash    = sha256((prev ?? '') + '\n' + canonical(payload))
 *
 * The state snapshot is a local anchor, not an external witness: it detects a
 * deleted prefix (after retention), a deleted tail, and entries appended behind
 * the log's back, but an attacker who can rewrite both the log and its state
 * can produce a self-consistent chain. See README.md for the MVP boundary.
 */
import { createHash, randomUUID } from 'node:crypto'
import {
  appendFileSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir, hostname } from 'node:os'
import { basename, dirname, join } from 'node:path'

export const SCHEMA_VERSION = 1
export const DEFAULT_MAX_ENTRIES = 10_000
export const DEFAULT_RETENTION_DAYS = 0
export const DEFAULT_MAX_EVIDENCE_BYTES = 16_384
export const DEFAULT_MAX_DETAIL_BYTES = 65_536
export const DEFAULT_EXPORT_LIMIT = 1_000
export const DEFAULT_TAIL_LIMIT = 20
export const MAX_TAIL_LIMIT = 10_000
export const MAX_EXPORT_LIMIT = 10_000
export const AUDIT_DIR_NAME = 'audit-log'
export const AUDIT_FILE_NAME = 'audit.jsonl'
export const REDACTED = '[REDACTED]'

const MAX_ENTRIES_CAP = 1_000_000
const MAX_RETENTION_DAYS = 36_500
const MAX_BLOB_BYTES = 4_194_304
const DAY_MS = 86_400_000

const FIELD_LIMITS = Object.freeze({
  type: 128,
  actor: 256,
  sessionId: 256,
  tool: 128,
  target: 2_048,
  outcome: 128,
})

const REQUIRED_RECORD_KEYS = Object.freeze([
  'v', 'id', 'seq', 'ts', 'type', 'actor', 'sessionId', 'tool', 'target',
  'outcome', 'detailHash', 'evidence', 'prev', 'hash',
])

// ---------------------------------------------------------------------------
// Paths, small helpers
// ---------------------------------------------------------------------------

/** Default DSH home directory; the same convention as dsh-install-ledger. */
export function defaultHome() {
  return process.env.DSH_HOME || join(homedir(), '.dsh')
}

/** Default audit log path for a DSH home. */
export function defaultPath(home = defaultHome()) {
  return join(home, AUDIT_DIR_NAME, AUDIT_FILE_NAME)
}

/** Lowercase sha256 hex digest of a string or Buffer. */
export function sha256(value) {
  return createHash('sha256').update(value).digest('hex')
}

/** Deterministic JSON: object keys sorted recursively, arrays keep order. */
export function canonical(value) {
  if (value === null || value === undefined) return 'null'
  const kind = typeof value
  if (kind === 'string' || kind === 'boolean') return JSON.stringify(value)
  if (kind === 'number') return Number.isFinite(value) ? JSON.stringify(value) : 'null'
  if (kind === 'bigint') throw new TypeError('canonical: bigint is not JSON')
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonical(item))).join(',')}]`
  }
  if (kind === 'object') {
    const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort()
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
  }
  return 'null'
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function isHexDigest(value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)
}

function isHashRef(value) {
  return isPlainObject(value) && Number.isInteger(value.seq) && value.seq >= 1 && isHexDigest(value.hash)
}

function readIntOption(value, name, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (value === undefined || value === null) return fallback
  if (typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max) return value
  throw new Error(`${name} must be an integer between ${min} and ${max}`)
}

function readNumberOption(value, name, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (value === undefined || value === null) return fallback
  if (typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max) return value
  throw new Error(`${name} must be a number between ${min} and ${max}`)
}

function normalizeNow(value) {
  if (value === undefined || value === null) return new Date()
  const date = value instanceof Date ? new Date(value.getTime()) : new Date(value)
  if (Number.isNaN(date.getTime())) throw new Error('now must be a valid date')
  return date
}

/** Validate and normalize plugin / library options. Unknown keys are ignored. */
export function normalizeOptions(options = {}) {
  if (!isPlainObject(options)) throw new Error('audit options must be an object')
  const home = typeof options.home === 'string' && options.home.trim() !== '' ? options.home : defaultHome()
  const path = typeof options.path === 'string' && options.path.trim() !== '' ? options.path : defaultPath(home)
  return {
    home,
    path,
    statePath: `${path}.state.json`,
    lockPath: `${path}.lock`,
    maxEntries: readIntOption(options.maxEntries, 'maxEntries', DEFAULT_MAX_ENTRIES, { min: 0, max: MAX_ENTRIES_CAP }),
    retentionDays: readNumberOption(options.retentionDays, 'retentionDays', DEFAULT_RETENTION_DAYS, { min: 0, max: MAX_RETENTION_DAYS }),
    maxEvidenceBytes: readIntOption(options.maxEvidenceBytes, 'maxEvidenceBytes', DEFAULT_MAX_EVIDENCE_BYTES, { min: 1, max: MAX_BLOB_BYTES }),
    maxDetailBytes: readIntOption(options.maxDetailBytes, 'maxDetailBytes', DEFAULT_MAX_DETAIL_BYTES, { min: 1, max: MAX_BLOB_BYTES }),
    exportLimit: readIntOption(options.exportLimit, 'exportLimit', DEFAULT_EXPORT_LIMIT, { min: 0, max: MAX_EXPORT_LIMIT }),
  }
}

// ---------------------------------------------------------------------------
// Secret redaction (best effort; see README for the limits)
// ---------------------------------------------------------------------------

const SECRET_KEY_EXACT = new Set([
  'auth', 'authorization', 'proxyauthorization', 'bearer', 'cookie', 'setcookie',
  'token', 'accesstoken', 'refreshtoken', 'idtoken', 'authtoken', 'bearertoken',
  'apikey', 'xapikey', 'secret', 'clientsecret', 'secretkey', 'apisecret',
  'password', 'passwd', 'pwd', 'passphrase', 'privatekey', 'accesskey',
  'sessionkey', 'signingkey', 'encryptionkey', 'credential', 'credentials',
  'npmtoken', 'ghtoken', 'githubtoken', 'pat',
])

const SECRET_KEY_SUFFIXES = Object.freeze([
  'token', 'secret', 'password', 'passwd', 'passphrase', 'apikey', 'privatekey',
  'accesskey', 'clientsecret', 'credential', 'credentials', 'cookie',
  'authorization', 'bearer', 'signingkey', 'secretkey', 'encryptionkey', 'sessionkey',
])

/** Whether an object key names a credential-like field. */
export function isSensitiveKey(key) {
  if (typeof key !== 'string' || key === '') return false
  const normalized = key.replace(/[^a-z0-9]/gi, '').toLowerCase()
  if (SECRET_KEY_EXACT.has(normalized)) return true
  if (normalized.includes('authorization')) return true
  if (normalized.startsWith('auth') && !normalized.startsWith('author')) return true
  return SECRET_KEY_SUFFIXES.some((suffix) => normalized.length > suffix.length && normalized.endsWith(suffix))
}

const PAIR_KEYS = [
  'x[_-]?amz[_-]?security[_-]?token', 'x[_-]?amz[_-]?signature', 'x[_-]?amz[_-]?credential',
  'access[_-]?token', 'refresh[_-]?token', 'id[_-]?token', 'auth[_-]?token',
  'api[_-]?key', 'apikey', 'access[_-]?key', 'secret[_-]?key', 'private[_-]?key',
  'signing[_-]?key', 'encryption[_-]?key', 'client[_-]?secret',
  'secret', 'password', 'passwd', 'pwd', 'passphrase',
  'authorization', 'auth', 'cookie', 'credential', 'signature', 'sig', 'key', 'token',
].join('|')

const JSON_QUOTED_PAIR_RE = new RegExp(`(["'])(${PAIR_KEYS})\\1(\\s*[:=]\\s*)(["'])([^"']*)\\4`, 'gi')
const JSON_QUOTED_BARE_RE = new RegExp(`(["'])(${PAIR_KEYS})\\1(\\s*[:=]\\s*)([^\\s"'\`,;&]+)`, 'gi')
const QUOTED_PAIR_RE = new RegExp(`\\b(${PAIR_KEYS})\\b(\\s*[:=]\\s*)(["'])([^"']*)\\3`, 'gi')
const BARE_PAIR_RE = new RegExp(`\\b(${PAIR_KEYS})\\b(\\s*[:=]\\s*)([^\\s"'\`,;&]+)`, 'gi')

const STRING_RULES = [
  // PEM private key blocks (single or multi-line)
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, () => REDACTED],
  // Authorization header values
  [/\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{4,}/gi, (_match, scheme) => `${scheme} ${REDACTED}`],
  // Whole header values whose grammar allows spaces/commas (e.g. Digest, ApiKey, Cookie)
  [/\b(authorization|proxy-authorization)\b(["']?)(\s*[:=]\s*)([^\r\n]+)/gi, (_match, key, quote, sep) => `${key}${quote}${sep}${REDACTED}`],
  [/\b(cookie|set-cookie)\b(["']?)(\s*[:=]\s*)([^\r\n]+)/gi, (_match, key, quote, sep) => `${key}${quote}${sep}${REDACTED}`],
  // Well-known provider token formats
  [/\bgh[pousr]_[A-Za-z0-9]{16,}\b/g, () => REDACTED],
  [/\bgithub_pat_[A-Za-z0-9_]{16,}\b/g, () => REDACTED],
  [/\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g, () => REDACTED],
  [/\bxox[baprs]-[A-Za-z0-9-]{8,}\b/g, () => REDACTED],
  [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, () => REDACTED],
  [/\bAIza[0-9A-Za-z_-]{30,}\b/g, () => REDACTED],
  [/\bglpat-[A-Za-z0-9_-]{16,}\b/g, () => REDACTED],
  [/\bnpm_[A-Za-z0-9]{16,}\b/g, () => REDACTED],
  [/\bhf_[A-Za-z0-9]{16,}\b/g, () => REDACTED],
  // JWT-shaped strings
  [/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, () => REDACTED],
  // URL userinfo: scheme://user:pass@host or scheme://token@host
  [/(\b[a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi, (_match, scheme) => `${scheme}${REDACTED}@`],
  // JSON-like quoted key/value pairs inside free text
  [JSON_QUOTED_PAIR_RE, (_match, keyQuote, key, sep, valueQuote) => `${keyQuote}${key}${keyQuote}${sep}${valueQuote}${REDACTED}${valueQuote}`],
  [JSON_QUOTED_BARE_RE, (_match, keyQuote, key, sep) => `${keyQuote}${key}${keyQuote}${sep}${REDACTED}`],
  // key=value / key: value pairs, quoted first so spaces survive
  [QUOTED_PAIR_RE, (_match, key, sep, quote) => `${key}${sep}${quote}${REDACTED}${quote}`],
  [BARE_PAIR_RE, (_match, key, sep) => `${key}${sep}${REDACTED}`],
]

/** Redact known token shapes and key/value secrets from one string. */
export function scrubString(value) {
  if (typeof value !== 'string') return value
  let out = value
  for (const [pattern, replacement] of STRING_RULES) {
    out = out.replace(pattern, replacement)
  }
  return out
}

/**
 * Deep-copy a JSON value while redacting credential-like keys and values.
 * Never returns the original object; the result is safe to JSON.stringify.
 */
export function scrubValue(value) {
  if (value === undefined) return null
  let json
  try {
    const ancestors = []
    json = JSON.stringify(value, function replacer(key, current) {
      if (key !== '' && isSensitiveKey(key)) return REDACTED
      if (typeof current === 'string') return scrubString(current)
      if (typeof current === 'object' && current !== null) {
        while (ancestors.length > 0 && ancestors[ancestors.length - 1] !== this) ancestors.pop()
        if (ancestors.includes(current)) throw new TypeError('circular structure')
        ancestors.push(current)
      }
      return current
    })
  } catch (error) {
    throw new Error(`value is not JSON-serializable: ${scrubString(String(error?.message ?? error))}`)
  }
  if (json === undefined) return null
  return JSON.parse(json)
}

// ---------------------------------------------------------------------------
// Event normalization
// ---------------------------------------------------------------------------

function requiredField(value, name, maxLength) {
  if (typeof value !== 'string') throw new Error(`${name} is required and must be a string`)
  const cleaned = scrubString(value.trim())
  if (cleaned === '') throw new Error(`${name} must not be empty`)
  if (cleaned.length > maxLength) throw new Error(`${name} exceeds ${maxLength} characters`)
  return cleaned
}

function optionalField(value, name, maxLength) {
  if (value === undefined || value === null) return null
  if (typeof value !== 'string') throw new Error(`${name} must be a string or null`)
  const cleaned = scrubString(value.trim())
  if (cleaned === '') return null
  if (cleaned.length > maxLength) throw new Error(`${name} exceeds ${maxLength} characters`)
  return cleaned
}

function normalizeDetailHash(input, opts) {
  let detailHash = null
  const rawHash = input.detailHash
  if (rawHash !== undefined && rawHash !== null) {
    if (typeof rawHash !== 'string') throw new Error('detailHash must be a string')
    const trimmed = rawHash.trim().toLowerCase()
    if (trimmed !== '') {
      if (!isHexDigest(trimmed)) throw new Error('detailHash must be a 64-character hex sha256 digest')
      detailHash = trimmed
    }
  }
  if (input.detail !== undefined && input.detail !== null) {
    const safeDetail = scrubValue(input.detail)
    const serialized = JSON.stringify(safeDetail)
    const bytes = Buffer.byteLength(serialized, 'utf8')
    if (bytes > opts.maxDetailBytes) throw new Error(`detail exceeds maxDetailBytes (${bytes} > ${opts.maxDetailBytes})`)
    const computed = sha256(canonical(safeDetail))
    if (detailHash !== null && detailHash !== computed) {
      throw new Error('detailHash does not match sha256(canonical(detail))')
    }
    detailHash = computed
  }
  return detailHash
}

function normalizeEvidence(input, opts) {
  if (input.evidence === undefined || input.evidence === null) return null
  const safe = scrubValue(input.evidence)
  const bytes = Buffer.byteLength(JSON.stringify(safe), 'utf8')
  if (bytes > opts.maxEvidenceBytes) throw new Error(`evidence exceeds maxEvidenceBytes (${bytes} > ${opts.maxEvidenceBytes})`)
  return safe
}

function normalizeEventFields(input, opts) {
  if (!isPlainObject(input)) throw new Error('audit event must be an object')
  const actor = optionalField(input.actor, 'actor', FIELD_LIMITS.actor) ?? 'unknown'
  return {
    type: requiredField(input.type, 'type', FIELD_LIMITS.type),
    actor,
    sessionId: optionalField(input.sessionId, 'sessionId', FIELD_LIMITS.sessionId),
    tool: optionalField(input.tool, 'tool', FIELD_LIMITS.tool),
    target: optionalField(input.target, 'target', FIELD_LIMITS.target),
    outcome: optionalField(input.outcome, 'outcome', FIELD_LIMITS.outcome),
    detailHash: normalizeDetailHash(input, opts),
    evidence: normalizeEvidence(input, opts),
  }
}

/** Hash a detail value exactly as append() does (after redaction). */
export function hashDetail(detail) {
  return sha256(canonical(scrubValue(detail)))
}

/** Recompute the stored hash of a record (all fields except `hash`). */
export function computeRecordHash(record) {
  if (!isPlainObject(record)) throw new Error('record must be an object')
  const { hash: _ignored, ...payload } = record
  return sha256(`${payload.prev ?? ''}\n${canonical(payload)}`)
}

// ---------------------------------------------------------------------------
// Storage helpers
// ---------------------------------------------------------------------------

function readLogLines(path) {
  if (!existsSync(path)) return { lines: [], endsWithNewline: true }
  const text = readFileSync(path, 'utf8')
  if (text === '') return { lines: [], endsWithNewline: true }
  const lines = []
  const raw = text.split(/\r?\n/)
  raw.forEach((line, index) => {
    if (line.trim() !== '') lines.push({ line: index + 1, text: line })
  })
  return { lines, endsWithNewline: text.endsWith('\n') }
}

function readLogFile(opts) {
  const { lines, endsWithNewline } = readLogLines(opts.path)
  const records = lines.map(({ line, text }) => {
    let value
    try {
      value = JSON.parse(text)
    } catch {
      throw new Error(`audit log line ${line} is not valid JSON`)
    }
    if (!isPlainObject(value)) throw new Error(`audit log line ${line} is not a JSON object`)
    return value
  })
  return { records, endsWithNewline }
}

function serializeRecords(records) {
  return records.map((record) => `${JSON.stringify(record)}\n`).join('')
}

function parseState(raw) {
  if (!isPlainObject(raw)) throw new Error('state must be a JSON object')
  if (raw.v !== SCHEMA_VERSION) throw new Error('unsupported state version')
  const anchor = raw.anchor === undefined ? null : raw.anchor
  const head = raw.head === undefined ? null : raw.head
  if (anchor !== null && !isHashRef(anchor)) throw new Error('state anchor must be null or { seq, hash }')
  if (head !== null && !isHashRef(head)) throw new Error('state head must be null or { seq, hash }')
  if (anchor !== null && head !== null && head.seq <= anchor.seq) throw new Error('state head must come after anchor')
  return {
    v: SCHEMA_VERSION,
    anchor: anchor === null ? null : { seq: anchor.seq, hash: anchor.hash },
    head: head === null ? null : { seq: head.seq, hash: head.hash },
  }
}

function readState(statePath) {
  if (!existsSync(statePath)) return { exists: false, state: null, error: null }
  let text
  try {
    text = readFileSync(statePath, 'utf8')
  } catch (error) {
    return { exists: true, state: null, error: `cannot read state file: ${error?.message ?? error}` }
  }
  try {
    return { exists: true, state: parseState(JSON.parse(text)), error: null }
  } catch (error) {
    const message = error instanceof SyntaxError ? 'state file is not valid JSON' : String(error?.message ?? error)
    return { exists: true, state: null, error: scrubString(message) }
  }
}

function readStateOrThrow(opts) {
  const info = readState(opts.statePath)
  if (info.exists && info.error) throw new Error(`audit log state is invalid: ${info.error}`)
  return info.state
}

function atomicWrite(path, content) {
  const dir = dirname(path)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const temp = join(dir, `.${basename(path)}.${process.pid}.${randomUUID()}.tmp`)
  try {
    writeFileSync(temp, content, { encoding: 'utf8', mode: 0o600 })
    renameSync(temp, path)
  } catch (error) {
    try { unlinkSync(temp) } catch { /* temp file may not exist */ }
    throw error
  }
}

function writeState(opts, { anchor, head, now }) {
  const state = { v: SCHEMA_VERSION, anchor, head, updatedAt: now.toISOString() }
  parseState(state) // fail before touching disk if a caller built an invalid snapshot
  atomicWrite(opts.statePath, `${JSON.stringify(state)}\n`)
}

function sleepSync(ms) {
  const end = Date.now() + ms
  while (Date.now() < end) { /* short spin: append/prune critical sections are small */ }
}

/**
 * Serialize append/prune across processes with an exclusive lock file.
 * A lock left by a crashed writer is considered stale after 30 s.
 * @template T
 * @param {string} lockPath
 * @param {() => T} fn
 * @returns {T}
 */
function withFileLock(lockPath, fn) {
  const started = Date.now()
  for (;;) {
    let fd
    try {
      fd = openSync(lockPath, 'wx')
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error
      try {
        if (Date.now() - statSync(lockPath).mtimeMs > 30_000) {
          unlinkSync(lockPath)
          continue
        }
      } catch { /* lock vanished or unreadable: retry */ }
      if (Date.now() - started > 10_000) throw new Error(`dsh-audit-log: timed out waiting for lock ${lockPath}`)
      sleepSync(10)
      continue
    }
    try {
      writeFileSync(fd, `${process.pid}\n`, 'utf8')
      return fn()
    } finally {
      try { closeSync(fd) } catch { /* already closed */ }
      try { unlinkSync(lockPath) } catch { /* lock already gone */ }
    }
  }
}

function boundaryFromState(state, records) {
  if (records.length === 0) {
    if (state?.head) {
      throw new Error('audit log state records a head but the log is empty; refusing to modify (run audit_log_verify)')
    }
    return { anchor: state?.anchor ?? null, head: null }
  }
  const first = records[0]
  const last = records.at(-1)
  if (!isHashRef({ seq: last?.seq, hash: last?.hash })) {
    throw new Error('audit log tail record has no valid seq/hash; refusing to modify (run audit_log_verify)')
  }
  if (!state) {
    if (first?.prev !== null || first?.seq !== 1) {
      throw new Error('audit log state file is missing for a retained or non-genesis log; refusing to modify (run audit_log_verify)')
    }
    return { anchor: null, head: { seq: last.seq, hash: last.hash } }
  }
  if (!state.head || last.seq !== state.head.seq || last.hash !== state.head.hash) {
    throw new Error('audit log tail does not match state; refusing to modify (run audit_log_verify)')
  }
  const anchor = state.anchor
  if (anchor) {
    if (first?.prev !== anchor.hash || first?.seq !== anchor.seq + 1) {
      throw new Error('audit log head does not match anchor; refusing to modify (run audit_log_verify)')
    }
  } else if (first?.prev !== null || first?.seq !== 1) {
    throw new Error('audit log does not start at genesis and records no anchor; refusing to modify (run audit_log_verify)')
  }
  return { anchor, head: state.head }
}

// ---------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------

/**
 * Trim a contiguous oldest prefix so the hash chain stays intact.
 * @param {object[]} records chronological records
 * @param {{ maxEntries?: number, retentionDays?: number, now?: Date|string|number }} options
 * @returns {{ kept: object[], pruned: object[] }}
 */
export function applyRetention(records, options = {}) {
  if (!Array.isArray(records)) throw new Error('records must be an array')
  if (!isPlainObject(options)) throw new Error('retention options must be an object')
  const maxEntries = readIntOption(options.maxEntries, 'maxEntries', DEFAULT_MAX_ENTRIES, { min: 0, max: MAX_ENTRIES_CAP })
  const retentionDays = readNumberOption(options.retentionDays, 'retentionDays', DEFAULT_RETENTION_DAYS, { min: 0, max: MAX_RETENTION_DAYS })
  const now = normalizeNow(options.now)
  for (let index = 0; index < records.length; index += 1) {
    const record = records[index]
    if (!isPlainObject(record) || !Number.isInteger(record.seq) || typeof record.hash !== 'string') {
      throw new Error(`audit log record ${index} is malformed (seq/hash)`)
    }
  }
  let start = 0
  if (retentionDays > 0) {
    const cutoff = now.getTime() - retentionDays * DAY_MS
    while (start < records.length) {
      const ts = Date.parse(records[start].ts)
      if (!Number.isFinite(ts)) throw new Error(`audit log record ${start} has an invalid ts`)
      if (ts < cutoff) start += 1
      else break
    }
  }
  if (maxEntries > 0 && records.length - start > maxEntries) {
    start = Math.max(start, records.length - maxEntries)
  }
  if (start === 0) return { kept: records, pruned: [] }
  return { kept: records.slice(start), pruned: records.slice(0, start) }
}

// ---------------------------------------------------------------------------
// Append / prune
// ---------------------------------------------------------------------------

/**
 * Append one event to the hash-chained log.
 * @param {object} input event fields (`type` required; `actor`, `sessionId`, `tool`, `target`, `outcome`, `detailHash`/`detail`, `evidence` optional)
 * @param {object} [options] storage/config options plus `now` (test/backfill only)
 * @returns {object} the stored record plus `pruned` count
 */
export function appendEvent(input, options = {}) {
  const opts = normalizeOptions(options)
  const now = normalizeNow(options.now)
  const fields = normalizeEventFields(input, opts)
  mkdirSync(dirname(opts.path), { recursive: true })
  return withFileLock(opts.lockPath, () => {
    const state = readStateOrThrow(opts)
    const { records, endsWithNewline } = readLogFile(opts)
    const { anchor: currentAnchor, head } = boundaryFromState(state, records)
    const prev = head?.hash ?? currentAnchor?.hash ?? null
    const seq = (head?.seq ?? currentAnchor?.seq ?? 0) + 1
    const base = {
      v: SCHEMA_VERSION,
      id: randomUUID(),
      seq,
      ts: now.toISOString(),
      type: fields.type,
      actor: fields.actor,
      sessionId: fields.sessionId,
      tool: fields.tool,
      target: fields.target,
      outcome: fields.outcome,
      detailHash: fields.detailHash,
      evidence: fields.evidence,
      prev,
    }
    const record = { ...base, hash: sha256(`${prev ?? ''}\n${canonical(base)}`) }
    const all = [...records, record]
    const { kept, pruned } = applyRetention(all, {
      maxEntries: opts.maxEntries,
      retentionDays: opts.retentionDays,
      now,
    })
    if (pruned.length > 0) {
      atomicWrite(opts.path, serializeRecords(kept))
    } else {
      const prefix = records.length > 0 && !endsWithNewline ? '\n' : ''
      appendFileSync(opts.path, `${prefix}${JSON.stringify(record)}\n`, { encoding: 'utf8', mode: 0o600 })
    }
    const anchor = pruned.length > 0
      ? { seq: pruned.at(-1).seq, hash: pruned.at(-1).hash }
      : currentAnchor
    const nextHead = { seq: record.seq, hash: record.hash }
    writeState(opts, { anchor, head: nextHead, now })
    return { ...record, pruned: pruned.length }
  })
}

/**
 * Apply retention immediately (age and/or max entries), rewriting the log
 * atomically when a prefix is removed.
 * @param {object} [options] storage/config options plus `now`
 * @returns {{ pruned: number, kept: number, anchor: object|null, head: object|null }}
 */
export function pruneLog(options = {}) {
  const opts = normalizeOptions(options)
  const now = normalizeNow(options.now)
  mkdirSync(dirname(opts.path), { recursive: true })
  return withFileLock(opts.lockPath, () => {
    const state = readStateOrThrow(opts)
    const { records } = readLogFile(opts)
    const { anchor: currentAnchor, head } = boundaryFromState(state, records)
    const { kept, pruned } = applyRetention(records, {
      maxEntries: opts.maxEntries,
      retentionDays: opts.retentionDays,
      now,
    })
    if (pruned.length === 0) return { pruned: 0, kept: kept.length, anchor: currentAnchor, head }
    atomicWrite(opts.path, serializeRecords(kept))
    const anchor = { seq: pruned.at(-1).seq, hash: pruned.at(-1).hash }
    const nextHead = kept.length > 0 ? { seq: kept.at(-1).seq, hash: kept.at(-1).hash } : null
    writeState(opts, { anchor, head: nextHead, now })
    return { pruned: pruned.length, kept: kept.length, anchor, head: nextHead }
  })
}

// ---------------------------------------------------------------------------
// Verify
// ---------------------------------------------------------------------------

function validateRecordShape(record) {
  for (const key of REQUIRED_RECORD_KEYS) {
    if (!(key in record)) return `missing required field "${key}"`
  }
  if (record.v !== SCHEMA_VERSION) return 'unsupported record version'
  if (typeof record.id !== 'string' || record.id.length === 0) return 'id must be a non-empty string'
  if (!Number.isInteger(record.seq) || record.seq < 1) return 'seq must be a positive integer'
  if (typeof record.ts !== 'string' || !Number.isFinite(Date.parse(record.ts))) return 'ts must be an ISO timestamp'
  if (typeof record.type !== 'string' || record.type.length === 0) return 'type must be a non-empty string'
  if (typeof record.actor !== 'string' || record.actor.length === 0) return 'actor must be a non-empty string'
  for (const key of ['sessionId', 'tool', 'target', 'outcome']) {
    if (record[key] !== null && typeof record[key] !== 'string') return `${key} must be a string or null`
  }
  if (record.detailHash !== null && !isHexDigest(record.detailHash)) return 'detailHash must be null or a 64-character hex digest'
  if (record.prev !== null && !isHexDigest(record.prev)) return 'prev must be null or a 64-character hex digest'
  if (!isHexDigest(record.hash)) return 'hash must be a 64-character hex digest'
  return null
}

/**
 * Verify the hash chain, retained prefix anchor and tail head.
 * `ok` and `valid` both carry the chain verdict: a detected tamper is a normal
 * result with `firstBad`, not a thrown error.
 * @param {object} [options] storage/config options
 */
export function verifyLog(options = {}) {
  const opts = normalizeOptions(options)
  const stateInfo = readState(opts.statePath)
  if (stateInfo.exists && stateInfo.error) {
    return {
      ok: false,
      valid: false,
      count: 0,
      anchor: null,
      head: null,
      firstBad: { index: -1, reason: 'state-invalid', message: stateInfo.error },
    }
  }
  const state = stateInfo.state
  const anchor = state?.anchor ?? null
  const stateHead = state?.head ?? null
  const { lines } = readLogLines(opts.path)

  function failure(index, { line, record, reason, message, count = index }) {
    const firstBad = { index }
    if (Number.isInteger(line)) firstBad.line = line
    if (record && Number.isInteger(record.seq)) firstBad.seq = record.seq
    if (record && typeof record.id === 'string') firstBad.id = scrubString(record.id)
    firstBad.reason = reason
    if (message) firstBad.message = message
    return { ok: false, valid: false, count, anchor, head: stateHead, firstBad }
  }

  let expectedPrev = anchor ? anchor.hash : null
  let expectedSeq = anchor ? anchor.seq + 1 : 1
  let recordCount = 0
  let lastRecord = null

  for (let index = 0; index < lines.length; index += 1) {
    const { line, text } = lines[index]
    let record
    try {
      record = JSON.parse(text)
    } catch {
      return failure(index, { line, reason: 'invalid-json', message: 'line is not valid JSON' })
    }
    if (!isPlainObject(record)) {
      return failure(index, { line, reason: 'invalid-record', message: 'record is not a JSON object' })
    }
    if (index === 0 && !stateInfo.exists && (record.prev !== null || record.seq !== 1)) {
      return failure(0, {
        line,
        record,
        reason: 'missing-anchor',
        message: 'state file is missing; retained entries that do not start at genesis cannot be verified',
      })
    }
    const shapeError = validateRecordShape(record)
    if (shapeError) {
      return failure(index, { line, record, reason: 'invalid-record', message: shapeError })
    }
    if (record.prev !== expectedPrev) {
      return failure(index, {
        line,
        record,
        reason: 'prev-mismatch',
        message: `expected prev ${expectedPrev ?? 'null'}, got ${record.prev ?? 'null'}`,
      })
    }
    if (record.seq !== expectedSeq) {
      return failure(index, { line, record, reason: 'seq-mismatch', message: `expected seq ${expectedSeq}, got ${record.seq}` })
    }
    const computed = computeRecordHash(record)
    if (computed !== record.hash) {
      return failure(index, { line, record, reason: 'hash-mismatch', message: 'stored hash does not match sha256(prev + canonical payload)' })
    }
    recordCount = index + 1
    lastRecord = record
    expectedPrev = record.hash
    expectedSeq = record.seq + 1
  }

  if (state) {
    if (stateHead === null) {
      if (recordCount > 0) {
        const line = lines[recordCount - 1]?.line
        return failure(recordCount - 1, {
          line,
          record: lastRecord,
          reason: 'head-mismatch',
          message: 'state records no head but the log contains entries',
          count: recordCount,
        })
      }
      return { ok: true, valid: true, count: 0, anchor, head: null, firstBad: null }
    }
    if (recordCount === 0) {
      return {
        ok: false,
        valid: false,
        count: 0,
        anchor,
        head: stateHead,
        firstBad: { index: 0, reason: 'truncated-tail', message: `state head seq ${stateHead.seq} is missing from the log` },
      }
    }
    if (lastRecord.seq === stateHead.seq && lastRecord.hash === stateHead.hash) {
      return { ok: true, valid: true, count: recordCount, anchor, head: stateHead, firstBad: null }
    }
    if (lastRecord.seq < stateHead.seq) {
      const nextLine = (lines[recordCount - 1]?.line ?? 0) + 1
      return failure(recordCount, {
        line: nextLine,
        record: lastRecord,
        reason: 'truncated-tail',
        message: `state head is seq ${stateHead.seq} but the log ends at seq ${lastRecord.seq}`,
      })
    }
    return failure(recordCount - 1, {
      line: lines[recordCount - 1]?.line,
      record: lastRecord,
      reason: 'head-mismatch',
      message: 'log tail does not match state head',
      count: recordCount,
    })
  }

  // No state file: a genesis chain is self-verifying; tail truncation cannot be detected.
  const finalHead = lastRecord ? { seq: lastRecord.seq, hash: lastRecord.hash } : null
  return { ok: true, valid: true, count: recordCount, anchor: null, head: finalHead, firstBad: null }
}

// ---------------------------------------------------------------------------
// Export / tail
// ---------------------------------------------------------------------------

function parseTimeBound(value, name) {
  if (value === undefined || value === null) return null
  if (typeof value === 'string' && value.trim() === '') return null
  let ms
  if (value instanceof Date) {
    ms = value.getTime()
  } else if (typeof value === 'number') {
    ms = value
  } else if (typeof value === 'string') {
    const trimmed = value.trim()
    ms = /^-?\d+$/.test(trimmed) ? Number(trimmed) : Date.parse(trimmed)
  } else {
    throw new Error(`${name} must be an ISO timestamp, epoch milliseconds, or Date`)
  }
  if (!Number.isFinite(ms)) throw new Error(`${name} is not a valid timestamp`)
  return ms
}

function normalizeTypeFilter(value) {
  if (value === undefined || value === null) return null
  const list = typeof value === 'string' ? [value] : Array.isArray(value) ? value : null
  if (list === null) throw new Error('type filter must be a string or an array of strings')
  const types = []
  for (const item of list) {
    if (typeof item !== 'string') throw new Error('type filter entries must be strings')
    const trimmed = item.trim()
    if (trimmed === '') continue
    if (trimmed.length > FIELD_LIMITS.type) throw new Error('type filter entry is too long')
    if (!types.includes(trimmed)) types.push(trimmed)
  }
  if (types.length === 0) return null
  if (types.length > 64) throw new Error('type filter accepts at most 64 types')
  return types
}

/** Map one stored record to a flat, ECS-aligned SIEM event. */
export function toSiem(record) {
  const messageParts = [
    record.type,
    record.outcome,
    record.actor ? `actor=${record.actor}` : null,
    record.tool ? `tool=${record.tool}` : null,
    record.target ? `target=${record.target}` : null,
  ].filter(Boolean)
  return {
    '@timestamp': record.ts ?? null,
    'event.kind': 'event',
    'event.category': ['audit'],
    'event.action': record.type ?? null,
    'event.outcome': record.outcome ?? 'unknown',
    'event.id': record.id ?? null,
    'event.sequence': record.seq ?? null,
    'user.name': record.actor ?? 'unknown',
    'session.id': record.sessionId ?? null,
    'tool.name': record.tool ?? null,
    'host.name': hostname(),
    'audit.schema': 'dsh-audit-log/v1',
    'audit.version': record.v ?? null,
    'audit.target': record.target ?? null,
    'audit.detail_hash': record.detailHash ?? null,
    'audit.evidence': record.evidence ?? null,
    'audit.hash': record.hash ?? null,
    'audit.prev_hash': record.prev ?? null,
    message: messageParts.join(' ') || 'audit event',
  }
}

/**
 * Export matching records as JSONL or a JSON array, optionally SIEM-shaped.
 * `from`/`to` are inclusive bounds on record `ts`; `type`/`types` match exactly.
 * @param {object} [options] storage options plus `format`, `from`, `to`, `type`, `types`, `siem`, `limit`
 */
export function exportEvents(options = {}) {
  if (!isPlainObject(options)) throw new Error('export options must be an object')
  const opts = normalizeOptions(options)
  const format = options.format ?? 'jsonl'
  if (format !== 'jsonl' && format !== 'json') throw new Error('format must be "jsonl" or "json"')
  const siem = options.siem === true
  const from = parseTimeBound(options.from, 'from')
  const to = parseTimeBound(options.to, 'to')
  if (from !== null && to !== null && from > to) throw new Error('from must not be later than to')
  const types = normalizeTypeFilter(options.type ?? options.types)
  const limit = readIntOption(options.limit, 'limit', 0, { min: 0, max: MAX_EXPORT_LIMIT })
  const { records } = readLogFile(opts)
  const matched = []
  for (let index = 0; index < records.length; index += 1) {
    const record = records[index]
    const ts = Date.parse(record.ts)
    if (!Number.isFinite(ts)) throw new Error(`audit log record ${index} has an invalid ts`)
    if (from !== null && ts < from) continue
    if (to !== null && ts > to) continue
    if (types !== null && !types.includes(record.type)) continue
    matched.push(record)
  }
  const selected = limit > 0 && matched.length > limit ? matched.slice(0, limit) : matched
  const items = selected.map((record) => {
    const safe = scrubValue(record)
    return siem ? toSiem(safe) : safe
  })
  const data = format === 'json'
    ? JSON.stringify(items, null, 2)
    : (items.length > 0 ? `${items.map((item) => JSON.stringify(item)).join('\n')}\n` : '')
  return {
    format,
    count: items.length,
    total: matched.length,
    truncated: selected.length < matched.length,
    siem,
    data,
  }
}

/**
 * Read the most recent N records (chronological order, oldest first).
 * Stored records are re-scrubbed on read as defense in depth.
 * @param {object} [options] storage options plus `limit` (or `n`/`count`)
 */
export function tailEvents(options = {}) {
  if (!isPlainObject(options)) throw new Error('tail options must be an object')
  const opts = normalizeOptions(options)
  const limit = readIntOption(
    options.limit ?? options.n ?? options.count,
    'limit',
    DEFAULT_TAIL_LIMIT,
    { min: 1, max: MAX_TAIL_LIMIT },
  )
  const { records } = readLogFile(opts)
  const start = Math.max(0, records.length - limit)
  const events = records.slice(start).map((record) => scrubValue(record))
  return { count: events.length, total: records.length, events }
}

// ---------------------------------------------------------------------------
// Service factory
// ---------------------------------------------------------------------------

/**
 * Create the bound `ctx.auditLog` service object. The storage path is fixed at
 * creation time; callers can filter exports but cannot redirect the log or
 * backdate timestamps through the service.
 * @param {object} [config] same options as normalizeOptions
 */
export function createAuditLog(config = {}) {
  const opts = normalizeOptions(config)
  const pinPath = (extra) => {
    const merged = isPlainObject(extra) ? { ...extra } : {}
    return { ...merged, home: opts.home, path: opts.path }
  }
  const api = {
    /** Absolute path of the JSONL log. */
    get path() { return opts.path },
    get maxEntries() { return opts.maxEntries },
    get retentionDays() { return opts.retentionDays },
    /** Append one event with the host's current timestamp. */
    append(event) {
      return appendEvent(event, opts)
    },
    /** Verify chain, retained prefix anchor and tail head. `ok`/`valid` is the verdict. */
    verify() {
      return verifyLog(opts)
    },
    /** Export filtered records; see exportEvents(). */
    export(exportOptions = {}) {
      if (!isPlainObject(exportOptions)) throw new Error('export options must be an object')
      return exportEvents(pinPath(exportOptions))
    },
    /** Read recent records: tail(5) or tail({ limit: 5 }). */
    tail(countOrOptions = DEFAULT_TAIL_LIMIT) {
      let tailOptions
      if (typeof countOrOptions === 'number') tailOptions = { limit: countOrOptions }
      else if (isPlainObject(countOrOptions)) tailOptions = { ...countOrOptions }
      else throw new Error('tail expects a positive integer or an options object')
      return tailEvents(pinPath(tailOptions))
    },
    /** Apply configured retention now (uses the host's current timestamp). */
    prune() {
      return pruneLog(opts)
    },
  }
  return Object.freeze(api)
}
