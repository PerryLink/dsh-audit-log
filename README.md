# dsh-audit-log

DeepSeek Harness 的本地哈希链审计日志（**0.3.2**，host-only、纯 JS、无构建、无第三方依赖）。

> **声明 / Disclaimer**：本项目是 PerryLink 社区插件，**与 DeepSeek 官方无关联（not affiliated with DeepSeek）**。DeepSeek、DeepSeek Harness 等名称归其各自权利人所有。许可证：Apache-2.0。

> **npm（2026-12-19）**：`dsh-audit-log@0.3.2` 已在 npm 首次发布（维护者 npm token 上传，无 npm provenance）；安装：`dsh plugin --profile web add dsh-audit-log`。GitHub / 本地安装仍可用。English: [README-en.md](README-en.md)。

`dsh-audit-log` 是审计事件的**完整性 / 保留 / SIEM 导出**权威：事件以 JSONL 追加落盘，每条记录通过 `sha256(prevHash + canonical payload)` 串成哈希链；提供 `ctx.auditLog` 服务给其他 Host 插件直接调用，同时向模型暴露 4 个工具：`audit_log_append`、`audit_log_verify`、`audit_log_export`、`audit_log_tail`。挂载时（默认 `autoIngest: true`）还会监听宿主 `internal/dispatch` 的 `session/event`，自动记录 `permissionRules/decision`、`permissionRules/network` 与 `autoReview/verdict`（含 0.3.x 的 `plugin:` 前缀拼写）。0.3.0 起默认 `cuaIngest: true`，额外记录 CUA 操作与（best effort 观察到的）CUA 应用授权/系统输入审批，详见「CUA 证据桥」。

```text
$DSH_HOME/audit-log/
├── audit.jsonl              # 追加式事件日志（一行一条 JSON）
├── audit.jsonl.state.json   # 本地锚点 anchor + 链头 head（检测前缀/尾部被删）
└── audit.jsonl.lock         # 跨进程 append/prune 互斥锁
```

默认 `DSH_HOME` 取 `$DSH_HOME`，否则 `~/.dsh`（与 `dsh-install-ledger` 相同约定）。

最近一次核验：DeepSeek Harness `dsh-v0.3.0-rc.4`（2026-12-18；2026-12-19 复测，Node `v24.22.3`）。Trust Suite 的共享事件契约见 [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)。

## 安装与启用（临时 profile 已验证；真实会话工具调用未验证）

本包是标准 DSH bundle：

```sh
# npm（2026-12-19 首次发布）
dsh plugin --profile web add dsh-audit-log

# GitHub 渠道
dsh plugin --profile web add github:PerryLink/dsh-audit-log

# 本地 checkout 或打包 tarball
dsh plugin --profile web add /path/to/dsh-audit-log
```

`web` 只是示例 profile 名，请传实际使用的 profile。

- `package.json` 声明 `dsh.bundle.patch: ./cordis.patch.yml`；`cordis.patch.yml` 插入 id/name 为 `dsh-audit-log` 的 Host 行。
- 通过 DSH 的插件安装入口（Plugin Manager / `install_bundle`）安装本目录或打包产物；具体 profile 激活流程以宿主版本为准。**已在临时 DSH profile 中用 `dsh plugin --profile verify add <tarball>` 安装并通过 `--dump-config` 确认插件行出现**；**未在运行中的真实会话里调用工具**；本地已用 checkout 的 Cordis 4.2.1 运行时直接加载验证 `ctx.provide` / `inject` / `ctx.effect` 生命周期（见下「验证与未验证」）。
- 无 Client/UI 入口；提供 icon 与 `locale/*.json` 显示元数据（插件列表卡片）。真实 GUI 会话中的显示效果**未验证**。
- 无 `Config` schema 导出；配置在 `apply(ctx, config)` 内手动校验，非法值会使激活失败并抛错。

### 运行时开销与权限速览

| 维度 | 声明与边界 |
|---|---|
| **挂载组件** | 4 个工具（`audit_log_append`、`audit_log_verify`、`audit_log_export`、`audit_log_tail`）、`ctx.auditLog` 服务与 `dsh-audit-log` CLI（纯 host，无 UI、零第三方依赖） |
| **权限与隔离** | 仅在 `$DSH_HOME/audit-log/` 追加哈希链 JSONL 与锚点文件；CUA 证据桥为只读观察者，不拦截、不否决，也不记录输入正文或截图 |
| **外联与网络** | 零外联、零遥测；所有日志写入、校验与 SIEM JSONL/JSON 导出均在本地完成 |
| **模型与上下文开销** | 0 模型调用；默认限制单条 `evidence`（16 KiB）、`detail`（64 KiB）与最大条数（10,000 条）以防无界增长 |

## Trust Suite（安全治理闭环）

`dsh-audit-log` 是 PerryLink **Trust Suite** 的审计权威。同一体系的其他独立、非官方插件：

- [dsh-permission-rules](https://github.com/PerryLink/dsh-permission-rules)：规则 allow / deny / ask 与网络策略。
- [dsh-auto-review](https://github.com/PerryLink/dsh-auto-review)：执行前的第二模型审查。
- [dsh-review-inbox](https://github.com/PerryLink/dsh-review-inbox)：人类例外队列（审查回退与 permission `ask`）。
- [dsh-review-lenses](https://github.com/PerryLink/dsh-review-lenses)：Session review view 的 ForgeLens 过滤器（UI 侧，不在事件链中）。

统一流程、事件契约、配置、命令、已验证/未验证分层与限制见 [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)。要点：permission-rules 与 auto-review 写只日志会话事件；audit-log 与 review-inbox 各自独立订阅同一 `session/event`（audit-log 记录全部映射事件，review-inbox 只入队人类例外）；CUA 证据只由 audit-log 采集；三个包不共享存储、不互相 import。

## 配置

`cordis.patch.yml` 默认值；所有字段可选：

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `path` | `$DSH_HOME/audit-log/audit.jsonl` | 日志绝对路径；建议显式给绝对路径。`state` 为 `<path>.state.json`，锁为 `<path>.lock` |
| `autoIngest` | `true` | 挂载时自动记录 permission-rules / auto-review 的三类会话事件；`false` 关闭，仅保留工具/服务显式写入 |
| `cuaIngest` | `true` | 在 `autoIngest` 开启时额外采集 CUA 操作/审批证据；`false` 只关闭 CUA 采集，不影响会话事件采集。`autoIngest: false` 会关闭全部自动采集 |
| `maxEntries` | `10000` | 最多保留条数；`0` = 不限制；上限 `1,000,000`。超出时从最旧前缀裁剪 |
| `retentionDays` | `0` | 按天保留；`0` = 关闭；上限 `36500`。`ts < now - days` 的最旧前缀被裁剪 |
| `maxEvidenceBytes` | `16384` | 单条 `evidence` 序列化后上限（字节）；超出拒绝写入 |
| `maxDetailBytes` | `65536` | 单条 `detail` 序列化后上限（字节）；超出拒绝写入 |
| `exportLimit` | `1000` | `audit_log_export` 工具未显式传 `limit` 时的默认上限；`0` = 不限制；上限 `10000` |

```yaml
- insert:
    - id: dsh-audit-log
      name: dsh-audit-log
      config:
        autoIngest: true
        cuaIngest: true
        maxEntries: 10000
        retentionDays: 0
        maxEvidenceBytes: 16384
        maxDetailBytes: 65536
        exportLimit: 1000
```

## CUA 证据桥（0.3.0）

DSH 0.3.0-rc.x 的 CUA 默认开启。宿主目前**没有**持久化的 CUA 审批事件，操作提交事件也不携带输入文本/截图；本插件只做**证据采集**，不是 CUA 控制面，不拦截、不否决、不改变 UI 或宿主行为。

监听点（都只从宿主事件/中间件读取元数据）：

1. `cua/operation-submit`（emit）：每个 native CUA 请求提交时触发，事件带 `sessionId`、`method`、`target?{appId,appName,windowId?}`、`useSystemInput?`、`finished`。插件在 `finished` settle 后追加一条 `cua.operation`，**不在提交路径上阻塞**。事件本身不含输入文本、粘贴内容、截图或剪贴板，插件也**不监听** `cua/operation-prepare`（该事件会带 `typeText`/`paste` 原文，并会改变宿主的 prepare 行为）。
2. `user-questions/request`（waterfall）：CUA 的应用授权（question id `cua-app-access`，`intent.kind: "approval"`）和显式系统输入授权（`cua-system-input`）都经此询问人类。插件注册一个**只观察、始终调用 `next()`** 的中间件（`prepend: true`，在结果 settle 后追加），把 CUA 请求的 `cua.approval` 记录到证据链。非 CUA 请求原样 `next()`；CUA 请求的回答/异常原样返回/重抛。**不记录问题文本、detail、选项文案、自定义“Other”文本**；只记录本地生成的 `requestId`、结构化 intent（kind/questionId/subject/remember）与 outcome。

记录形状：

```json
{
  "type": "cua.operation",
  "actor": "agent",
  "sessionId": "sess-...",
  "tool": "cua.typeText",
  "target": "Editor@win-1",
  "outcome": "settled",
  "evidence": {
    "method": "typeText",
    "target": { "appId": "app-...", "appName": "Editor", "windowId": "win-1" },
    "useSystemInput": false,
    "finished": { "settled": true, "ok": true, "windowId": "win-1" }
  }
}
```

```json
{
  "type": "cua.approval",
  "actor": "dsh-cua",
  "sessionId": "sess-...",
  "target": "1Password",
  "outcome": "approved",
  "evidence": {
    "requestId": "<uuid>",
    "intent": { "kind": "approval", "questionId": "cua-app-access", "subject": "1Password", "remember": true }
  }
}
```

- `cua.operation.outcome`：`settled`（`finished` 正常 resolve）或 `failed`（`finished` 非预期 reject；宿主契约称其永不 reject）。**宿主事件不报告 native 操作成功/失败/取消**，所以这里只声明「请求已 settle」，不伪造结果；如需操作成败，请与会话 JSONL 的 tool result 另行关联。
- `cua.approval.outcome`：`approved` / `rejected` / `cancelled` / `timed_out` / `unavailable` / `error`；`requestId` 是插件本地生成的关联 id（宿主当前不提供持久 request id）。只在请求 settled 后写一条，**pending 中的请求不会落盘**；`actor` 表示观测来源（`dsh-cua`），不代表作答者身份（宿主也不记录作答者）。
- `cua.approval.outcome` 记录的是 `user-questions` 上观察到的回答：回答之后调用方仍可能因取消/并发撤销而拒绝授予（例如 app consent 的 revision 校验），因此它**不保证授权最终落库或生效**；需要确认授权状态时以 CUA 的 app consent 列表/宿主存储为准。
- 识别依据是宿主 question id + `intent.kind: "approval"`（模型可见的 `ask_user_question` 工具不能设置 `intent`）；这是观测元数据，不是来源密码学证明。CUA 首次使用提示（`cua-first-use`）不是授权决定，不记录。
- 该中间件属于 `user-questions` 观察面：若请求在插件加载前完成、由不经过该 waterfall 的路径处理，或插件/宿主崩溃时仍在等待，则不会出现在证据链。它不是 veto，不能阻止或撤销授权。

## 记录格式与哈希链

```json
{
  "v": 1,
  "id": "8f0c2c7e-...（uuid）",
  "seq": 1,
  "ts": "2026-12-14T10:00:00.000Z",
  "type": "tool.call",
  "actor": "agent",
  "sessionId": "sess-42",
  "tool": "read",
  "target": "/tmp/x",
  "outcome": "success",
  "detailHash": "64 位小写 hex 或 null",
  "evidence": { "ok": true },
  "prev": null,
  "hash": "sha256(prev + '\\n' + canonical(payload))"
}
```

- `payload` = 除 `hash` 之外的**全部**字段（含 `prev`）；`canonical` 为递归按键排序的确定性 JSON。
- `hash = sha256((prev ?? '') + '\n' + canonical(payload))`，`prev` 为上一记录 `hash`，创世记录为 `null`。
- `seq` 从 1 递增；保留裁剪后继续从锚点 `seq + 1` 递增，不重置。
- `detail` **从不落明文**：仅保存 `detailHash`。传 `detail` 时按 `sha256(canonical(scrubValue(detail)))` 计算；传 `detailHash`（64 hex）则校验格式并转小写；两者同时传必须一致。
- `evidence` 可选，脱敏后落盘；无 `evidence` 时为 `null`。
- `ts` 为宿主当前 UTC 时间（ISO 8601）。**服务与工具均不接受调用方回填时间**，避免审计时间被伪造；库级 `appendEvent(input, { now })` 仅供嵌入/测试使用。

## 完整性验证（`verify`）

`verify` 重算每条记录哈希，检查 `prev` / `seq` 链接、保留前缀锚点、尾部链头与状态快照，返回：

- `ok` 与 `valid`：**均为链判决**（true = 通过）。检测到篡改是正常返回值（`ok:false` + `firstBad`），不抛异常；只有读取/选项异常才会在工具层返回 `{ ok:false, error }`。
- `count`：失败点之前已通过验证的记录数；尾部/链头不一致时为已通过验证的总记录数。
- `head` / `anchor`：`{ seq, hash }`（无则省略）。
- `firstBad`：`{ index, line?, seq?, id?, reason, message? }`。`index` 为 0-based 记录下标；`-1` 表示状态文件级错误；`line` 为 1-based 文件行号。

| `reason` | 含义 |
|---|---|
| `invalid-json` | 某行不是合法 JSON |
| `invalid-record` | 记录不是对象、字段缺失/类型错误、版本不支持、哈希格式错误 |
| `missing-anchor` | 状态文件缺失且首条记录不是创世记录（无法验证被保留的前缀） |
| `prev-mismatch` | 与上一条记录的 `hash` 断开（调序、删中间行、改 `prev`、删首行） |
| `seq-mismatch` | `seq` 不连续 |
| `hash-mismatch` | 载荷被改，重算哈希与存储 `hash` 不符 |
| `truncated-tail` | 状态快照 `head` 比日志更靠后（尾部被删） |
| `head-mismatch` | 日志尾部与状态 `head` 不一致（含绕过服务直接把记录加到末尾） |
| `state-invalid` | 状态文件损坏/字段非法（`index: -1`） |

状态快照是**本地锚点**：保留裁剪后 `anchor` = 最后被裁记录；`head` = 最后保留记录。首条保留记录必须满足 `prev == anchor.hash` 且 `seq == anchor.seq + 1`。若状态文件丢失：创世日志仍可验证并可在下次 append 时重建状态，但**无法检测尾部截断**；已裁剪过的日志会报 `missing-anchor` 并拒绝继续写入（fail closed）。日志尾部与状态不一致时，append/prune 也会拒绝修改。

## 保留策略

- `maxEntries` / `retentionDays` 在每次 `append` 时执行；`ctx.auditLog.prune()` 或库函数 `pruneLog()` 可手动立即执行。
- 只能从**最旧连续前缀**裁剪（中间删除会断链）。保留裁剪后写入新 `anchor`，链继续可验证。
- 年龄裁剪依赖写入顺序（`ts` 预期单调）；若时钟回拨导致旧记录不在前缀内，不会被该次裁剪移除。
- 允许裁空：`kept = []`、`head = null`，`anchor` 保留最后被裁记录；下次 append 从 `anchor.seq + 1`、`prev = anchor.hash` 续链。

## 脱敏（best effort，不是 DLP）

写入前对 `actor`/`sessionId`/`tool`/`target`/`outcome`/`type` 与 `evidence` 递归脱敏；`export` 与 `tail` 读取时再次脱敏（防御旧数据/外部编辑）。`detail` 只存哈希。

- 敏感键名（规范化后精确或后缀匹配）：`authorization`、`cookie`、`token`、`accessToken`、`refreshToken`、`idToken`、`apiKey`、`X-Api-Key`、`secret`、`clientSecret`、`privateKey`、`accessKey`、`password`、`passwd`、`pwd`、`passphrase`、`credential(s)`、`pat` 等，值替换为 `[REDACTED]`。
- 字符串模式：PEM 私钥块、`Bearer/Basic/Token <v>`、`Authorization`/`Cookie` 整段头值、`gh[pousr]_…`、`github_pat_…`、`sk-…`/`pk-…`/`rk-…`、`xox[baprs]-…`、`AKIA/ASIA…`、`AIza…`、`glpat-…`、`npm_…`、`hf_…`、JWT（`eyJ….….…`）、URL userinfo（`scheme://user:pass@host`）、JSON 引号键值（`"token": "…"`）、`key=value`/`key: value`（含 `token=`、`password=`、`api_key=`、`X-Amz-Signature=`、`sig=`、`key=` 等）。
- 设计取舍：宁可过度脱敏（例如字符串中的 `key=value` 也会被替换），也不泄露已知形态密钥；`tokenCount`、`author`、`actor` 等非敏感名不受影响。
- **限制**：无法识别自定义/未知格式密钥；不扫描环境变量；不做加密存储、访问控制或文件权限加固。调用方仍应避免传入密钥。

## CLI（运维/CI）

```sh
node bin/dsh-audit-log.mjs verify --path /path/to/audit.jsonl
node bin/dsh-audit-log.mjs export --path /path/to/audit.jsonl --format json --siem --limit 1000
node bin/dsh-audit-log.mjs tail --path /path/to/audit.jsonl --limit 20
node bin/dsh-audit-log.mjs prune --path /path/to/audit.jsonl --max-entries 10000 --retention-days 30
```

`verify` 在链有效时退出 0，无效时退出 1，适合放进定时任务/CI。`export` 默认把数据写到 stdout；`--out` 可写文件。路径缺省为 `$DSH_HOME/audit-log/audit.jsonl`（`--path`/`--home` 可覆盖）。

## 模型可见工具

| 工具 | 参数 | 返回 / 行为 |
|---|---|---|
| `audit_log_append` | `type`（必填）、`actor`、`sessionId`、`tool`、`target`、`outcome`、`detailHash`、`detail`（object）、`evidence`（object） | 追加事件，返回 `ok/id/seq/hash/prev?/ts/pruned`。`actor` 缺省：在 agent 会话内为 `"agent"`，否则 `"unknown"`；`sessionId` 缺省取 `exec.agent.session.id` |
| `audit_log_verify` | 无 | 返回 `ok/valid/count/head?/anchor?/firstBad?`；`ok` 即链判决 |
| `audit_log_export` | `format`（`jsonl`\|`json`）、`from`、`to`、`type`、`types`、`siem`、`limit` | 返回 `ok/format/count/total/truncated/siem/data`；`data` 即导出文本 |
| `audit_log_tail` | `limit`（1–10000，默认 20） | 返回 `ok/count/total/events`（按时间正序，含最新 N 条） |

`audit_log_export` 的 `from`/`to` 为 `ts` 的**闭区间**（ISO 8601 或 epoch ms）；`type`/`types` 精确匹配；`limit: 0` 表示不限制（默认 `exportLimit`）。`siem: true` 时每条记录展平为 ECS 风格字段：

```json
{
  "@timestamp": "record.ts",
  "event.kind": "event",
  "event.category": ["audit"],
  "event.action": "record.type",
  "event.outcome": "record.outcome 或 unknown",
  "event.id": "record.id",
  "event.sequence": 1,
  "user.name": "record.actor",
  "session.id": "record.sessionId",
  "tool.name": "record.tool",
  "host.name": "os.hostname()",
  "audit.schema": "dsh-audit-log/v1",
  "audit.version": 1,
  "audit.target": "record.target",
  "audit.detail_hash": "record.detailHash",
  "audit.evidence": { "...": "脱敏后 evidence" },
  "audit.hash": "record.hash",
  "audit.prev_hash": "record.prev",
  "message": "type outcome actor=... tool=... target=..."
}
```

## 如何被其他插件调用（`ctx.auditLog` 事件约定）

其他 Host 插件声明注入 `auditLog` 即可（Cordis `inject` 约定；本地 Cordis 4.2.1 运行时已验证依赖插件能读到服务）：

```js
// 另一个 Host 插件
export const inject = ['auditLog']

export function apply(ctx) {
  const result = ctx.auditLog.append({
    type: 'policy.deny',          // 必填，建议点分命名，≤128 字符；开放集合，无枚举校验
    actor: 'plugin:my-guard',     // 谁触发；≤256；缺省 'unknown'
    sessionId: 'sess-...',        // 可选；≤256
    tool: 'bash',                 // 可选；≤128
    target: 'rm -rf /',           // 可选；≤2048（敏感串会被脱敏）
    outcome: 'denied',            // 可选；≤128
    detail: { rule: 'no-rm', cwd: '/w' }, // 可选；仅落 sha256，不落明文
    evidence: { matched: 'rm -rf' },      // 可选；脱敏后落盘，≤maxEvidenceBytes
  })
  // result: { ...record, pruned }，含 id / seq / hash / prev / ts / type / ... / pruned
}
```

- **事件类型约定（建议，不是枚举）**：`tool.call`、`tool.result`、`policy.allow`、`policy.deny`、`approval.request`、`approval.decision`、`plugin.install`、`plugin.remove`、`plugin.enable`、`config.change`、`session.start`、`session.end`、`auth.login`、`auth.failure`、`audit.verify`、`audit.export` 等。类型最多 128 字符，写入前做脱敏。
- **唯一权威约定**：业务插件只调用 `ctx.auditLog.append(...)` 记录事件；哈希链、保留（`maxEntries`/`retentionDays`）、锚点、脱敏、导出由本插件统一负责，业务插件不要自行落盘或另算链。
- **自动采集**：`autoIngest` 只映射三类已知会话事件——`permissionRules/decision` → `permission-rules.decision`、`permissionRules/network` → `permission-rules.network`、`autoReview/verdict` → `auto-review.verdict`；旧拼写与 0.3.x `plugin:` 拼写都会识别。未知事件、其它工具/审批事件不采集；按 `(sessionId, event.seq, eventType)` 在内存中去重，重启后不回填，重放事件可能再次写入；采集失败静默，不阻断宿主 dispatch。`cuaIngest`（默认 true）另采 `cua.operation` / `cua.approval`（见「CUA 证据桥」）。需要其它事件时仍由调用方显式 `append`。
- **`detail` vs `detailHash`**：通常直接传 `detail`，由服务计算摘要并只存摘要；若调用方已有摘要，传 `detailHash`（64 位 hex，大小写不敏感，存小写）。两者同时传时，`detailHash` 必须等于 `hashDetail(detail)`（`hashDetail` 为库导出，定义见 `lib/audit.mjs`），否则抛错。`detail` 为任意 JSON 值（工具层限制为 object）。
- **`evidence`**：工具层为 object；库/服务层接受任意 JSON 值；写入前脱敏并受 `maxEvidenceBytes` 限制，超出直接拒绝（不截断、不写半条记录）。
- **`ctx.auditLog` 方法**（服务创建时固定 `path`，不能经服务改路径或回填时间）：

| 成员 | 说明 |
|---|---|
| `path` | 只读，日志绝对路径 |
| `maxEntries` / `retentionDays` | 只读，当前配置 |
| `append(event)` | 追加事件，返回 `{ ...record, pruned }`；使用宿主当前时间 |
| `verify()` | 返回 `{ ok, valid, count, head, anchor, firstBad }`；`ok`/`valid` 即链判决 |
| `export(options?)` | `{ format, count, total, truncated, siem, data }`；选项同工具；**服务默认不设 limit（导出全部匹配项）**，与工具默认 `exportLimit` 不同 |
| `tail(n \| { limit })` | 返回 `{ count, total, events }`（旧→新） |
| `prune()` | 立即按当前配置执行保留裁剪，返回 `{ pruned, kept, anchor, head }` |

库级 API 在 `lib/audit.mjs`（如 `appendEvent`、`verifyLog`、`exportEvents`、`tailEvents`、`pruneLog`、`hashDetail`、`canonical`、`scrubValue`），供嵌入与测试使用。`package.json` 导出 `dsh-audit-log/lib/audit.mjs`；**跨插件按子路径 import 本包在 profile 中的解析行为未验证**，常规集成请只依赖 `ctx.auditLog`。

## 与 dsh-observe（OTel）的关系

- `dsh-observe` 从 `session/event` 生成 turn / step / 工具 / LLM span，默认在 span 上带 `metadata.sessionId`，负责延迟、token、成本与上下文压力等遥测。
- `dsh-audit-log` 只记安全相关事件（permissionRules/decision、permissionRules/network、autoReview/verdict）并维护哈希链；记录含 `sessionId`、`ts`，`sourceSeq` / `sourceEventType` 在 `detail` 内。
- 两者可以同时启用：它们各自独立监听 `session/event`（Cordis 广播），互不阻塞。关联建议用 `sessionId` + 时间（或 `sourceSeq`，当 span 有对应属性时）在 SIEM/OTel 后端 join；**审计日志是完整性权威，observe 是遥测导出，二者不互相替代**。
- 本包不直接发 OTel；需要 OTel 时配置 `dsh-observe`，并把 audit-log 的 JSONL/SIEM 导出送到同一后端。

## 测试

```sh
npm test
# 等价于
node --test tests/*.test.mjs
```

覆盖：追加/链公式/校验；载荷篡改、调序、删中间/首/尾行、伪造尾部、非法 JSON、状态损坏、状态缺失与 `missing-anchor`；`detail` 不落明文与 `detailHash`；JSONL/JSON 导出、时间闭区间与类型过滤、`limit/truncated`、SIEM 字段；`maxEntries`、`retentionDays`、裁空后续链、`prune`、`applyRetention`；配置校验；常见 token 模式与对象敏感键脱敏、导出/读取再脱敏；服务 API 边界；跨进程并发 append；Cordis 插件注册/清理、工具输出 schema 与 DSH 工具 schema 子集一致性、manifest/patch/默认路径；自动采集（三类事件映射、plugin 前缀归一化、去重、关闭开关、未知事件忽略）；CUA 证据桥（operation resolve/reject、`finished` 未 settle 不写、无输入文本/截图、审批 pass-through/结果分类/错误重抛、`cuaIngest: false`、`autoIngest: false`）；Trust Suite 闭环（`tests/trust-suite.test.mjs`：同一 dispatch 上模拟 0.3.x `plugin:` 前缀的 permission-rules / auto-review 事件，验证哈希链入账与链校验）。

## 安全、权限与遥测

- **权限**：host-only Cordis 插件。注入 `tools` 服务、注册 4 个工具，可选监听 `internal/dispatch`、`cua/operation-submit`、`user-questions/request`，并提供 `ctx.auditLog`。无 Client/UI 代码、无网络处理器。
- **数据访问**：只读写配置的审计文件及其 `.state.json` / `.lock`（默认 `$DSH_HOME/audit-log/` 下）。不扫描其它文件、环境变量、进程或截图；CUA 证据只读取事件元数据。
- **网络与遥测**：无网络请求、无出站遥测、无分析、无远程调用。只有运维者主动运行导出/CLI 或复制 JSONL 时数据才离开本机。
- **密钥**：写入与读取时做 best effort 脱敏；未知、编码或拆分形态的密钥可能漏过。不要把密钥写入日志。
- **非官方 / 非认证**：PerryLink 独立社区插件，未经 DeepSeek 审计、认证或背书。
- **限制**：不是 tamper-proof 存储（能同时改写日志与状态的主机管理员可伪造自洽链），不是 DLP，单文件，无签名/HMAC、无 WORM/远程锚定、无转发器。

## 验证与未验证（MVP 边界）

本地已验证（Node `v24.22.3`；2026-12-18 在 DSH `dsh-v0.3.0-rc.4`（semver）与 checkout（Cordis 4.2.1、JSON-Schema 校验器）上复核；较早条目保留当时日期与宿主版本）：

- 2026-12-19：`node --test` 49/49 通过（含新增 `tests/trust-suite.test.mjs`）；用**打包 tarball** 在临时 DSH profile 中 `dsh plugin --profile <temp> add <tarball>` 安装并确认插件行出现；`npm pack` 内容核对（含 `README-en.md` 与 `docs/TRUST-SUITE.md`）；首次发布 npm `0.3.2`（无 provenance，见上）。同一 verify profile 中对已安装 tarball 的 audit-log + review-inbox 做一次共享事件模拟：audit 3 条记录且链有效，inbox 2 条人类例外入队（模拟 dispatch，不是真实 GUI 会话）。
- 2026-12-18：`node --test` 48/48 通过；其中 CUA 证据桥用 mock 的 `cua/operation-submit`（`finished` resolve/reject）、`user-questions/request` waterfall（审批通过/拒绝/取消/无应答者）与真实临时 audit JSONL 验证，覆盖输入文本/截图/自由文本不落盘。
- 2026-12-18：用 checkout vendored Cordis 4.2.1 `Context` 直接验证 `cua/operation-submit` 的 `emit` 监听与 `user-questions/request` 的 `prepend` waterfall 观察器：审批回答对象原样返回、答案器只被调用一次、操作在 `finished` resolve 后落一条记录。**仅监听器级验证**；未在完整 DSH profile / 真实 CUA 会话中挂载。
- 2026-12-18：用 DSH checkout（`dsh-v0.3.0-rc.4-258-g9e7a095561`，rc.4 之后）的 built `packages/core/tools/lib/types/json-schema.js` 对 4 个工具的 parameters/output schema 及代表性返回值做了 `assertSupportedJsonSchema` / `validateJsonSchemaValue` 校验，全部通过。
- 2026-12-17：`node --test` 全绿；用 checkout 的 `packages/core/tools/lib/types/json-schema.js` 对 4 个工具的输出 schema 及代表性返回值做了 `assertSupportedJsonSchema` / `validateJsonSchemaValue` 校验。
- 2026-12-18：用 checkout 的 vendored Cordis 4.2.1 `Context` 实际挂载插件：`ctx.auditLog` 服务可读，4 个工具注册成功，`inject: ['auditLog']` 的依赖插件可读到服务，`fiber.dispose()` 后工具与服务均被清理。
- 2026-12-18：按 DSH 的 `semver.satisfies(runtimeVersion, range, { includePrerelease: true })` 与 strict semver 实测：`engines.dsh: >=0.2.1-0 <0.4.0-0 || >=0.3.0-0 <0.4.0-0` 接受 `0.3.0-rc.4`（strict 与 includePrerelease 均通过）与 `0.3.0-rc.3`，拒绝 `0.4.0-0`。
- 同进程/跨进程并发 append 通过本地文件锁保持单一有效链。

**未验证 / 不包含**：

- **未在运行中的真实会话里调用工具/验证 Plugin Manager 卡片、详情页与重启/HMR 行为**；已提供 `icon.svg` 与 `locale/*.json`，但实际 GUI 显示未验证。
- **未验证** 真实 DSH profile / 真实 CUA 会话中的挂载；`0.3.0-rc.4` 之外的 `engines.dsh` 版本未逐一实跑（`>=0.2.1-0 <0.4.0-0 || >=0.3.0-0 <0.4.0-0` 为声明范围；semver 实测接受 `0.3.0-rc.4`、拒绝 `0.4.0-0`）。
- **未验证** Windows / 网络文件系统上的锁与原子 rename 行为；未在 NFS 等共享盘上验证跨机互斥。
- **SIEM 字段只是 ECS 对齐的扁平映射**，未对 Splunk / Elastic / Sentinel 等具体产品做摄入验证；`event.category` 等字段可能需要各产品侧映射。
- **不是防篡改存储（tamper-proof）**：本地锚点可检测前缀/尾部删除与绕过服务的尾部追加，但能同时改写 `audit.jsonl` 与 `state.json` 的主机管理员可以伪造自洽链；无签名/HMAC、无外部 WORM/远程锚定、无转发器。
- **不是 DLP**：脱敏为模式匹配的 best effort，未知密钥格式可能漏过；不加密静态数据、不设文件权限、不扫描环境变量/进程内存。
- **自动采集范围有限**：只监听 `permissionRules/decision`、`permissionRules/network`、`autoReview/verdict` 三类会话事件；不监听一般工具调用、审批、插件安装等事件。事件需由源插件实际写入（若源插件关闭审计，则无事件可采）；其它事件由调用方显式 `append`。
- **CUA 证据不是完整 CUA 审批链**：宿主目前不产生持久 approval 事件；`cua.approval` 是对 `user-questions/request` waterfall 的 best-effort 观察，未覆盖插件加载前/不经过该 waterfall/崩溃时 pending 的请求，也不是 veto 或授权控制面。`cua.operation.outcome` 只能是 `settled`/`failed`，不能区分 native 成功/失败/取消；不记录输入文本、截图、剪贴板、密钥或粘贴内容。真实 macOS/Windows CUA 会话上的观测未验证。
- **有操作 CLI、无自动修复**：`bin/dsh-audit-log.mjs` 支持 `verify`、`export`、`tail`、`prune`；若在「追加行」与「写状态」之间崩溃，可能表现为 `head-mismatch`/`truncated-tail`，仍需人工核验，不提供自动 repair。
- 单日志单路径；无多 profile 路由、分片、轮转归档、压缩、流式分页或性能基准；`export`/`tail` 读取整个日志文件。
- 未验证跨插件子路径 import `dsh-audit-log/lib/audit.mjs` 在 DSH profile 中的解析；建议只用 `ctx.auditLog`。

## License

Apache-2.0（见 [LICENSE](LICENSE)）。本项目与 DeepSeek 官方无关联。
