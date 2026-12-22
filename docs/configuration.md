# dsh-audit-log 配置、哈希链与 CUA 证据桥参考

本文档汇总 `dsh-audit-log` 的 Cordis 配置项、四个工具与 `ctx.auditLog` 服务、哈希链完整性校验原因码与保留策略。Trust Suite 跨插件共享事件契约另见 [docs/TRUST-SUITE.md](TRUST-SUITE.md)。

## 1. Cordis 配置项

所有字段均可选；配置在 `apply(ctx, config)` 内严格校验，非法值将导致激活失败：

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

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `path` | `$DSH_HOME/audit-log/audit.jsonl` | 日志绝对路径；锚点为 `<path>.state.json`，互斥锁为 `<path>.lock` |
| `autoIngest` | `true` | 自动监听宿主 `session/event` 并记录 `permissionRules/*` 与 `autoReview/verdict` |
| `cuaIngest` | `true` | 在 `autoIngest` 开启时额外只读观察并记录 `cua.operation` 与 `cua.approval` |
| `maxEntries` | `10000` | 最大保留条数（`0` 不限，上限 `1,000,000`），超出从最旧前缀裁剪 |
| `retentionDays` | `0` | 按天保留（`0` 关闭，上限 `36500`），裁剪最旧连续前缀 |
| `maxEvidenceBytes` | `16384` | 单条 `evidence` 序列化字节上限 |
| `maxDetailBytes` | `65536` | 单条 `detail` 序列化字节上限（仅存 `detailHash`，不落明文） |
| `exportLimit` | `1000` | `audit_log_export` 未显式传 `limit` 时的默认上限（`0` 不限，上限 `10000`） |

## 2. 工具与 CLI 入口

| 工具 / 接口 | 用途 |
|---|---|
| `audit_log_append` | 追加一条带哈希链保护的审计事件（服务端生成 UTC `ts`，禁止回填） |
| `audit_log_verify` | 校验哈希链、序列连续性、保留锚点与尾部链头 |
| `audit_log_export` | 导出 SIEM 友好的 JSONL / JSON 审计记录 |
| `audit_log_tail` | 读取最近若干条审计记录 |
| `ctx.auditLog` | 供其他 Host 插件直接调用的内部服务接口（含 `prune()`） |
| `dsh-audit-log` CLI | 通过 `./bin/dsh-audit-log.mjs` 提供的命令行工具 |

## 3. 完整性验证失败原因码（`firstBad.reason`）

| `reason` | 含义 |
|---|---|
| `invalid-json` | 某行不是合法 JSON |
| `invalid-record` | 记录结构、字段类型、版本或哈希格式非法 |
| `missing-anchor` | 状态文件缺失且首条非创世记录（无法核验裁剪前缀，fail-closed） |
| `prev-mismatch` | 与上一条记录 `hash` 断开（调序、删行或篡改 `prev`） |
| `seq-mismatch` | `seq` 不连续 |
| `hash-mismatch` | 载荷被篡改，重算哈希不匹配 |
| `truncated-tail` | 状态快照 `head` 领先日志尾部（尾部被截断） |
| `head-mismatch` | 日志尾部与状态 `head` 不一致（含绕过服务直接追加） |
| `state-invalid` | 状态文件损坏或字段非法（`index: -1`） |
