# dsh-audit-log

**简体中文** | [English](README-en.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md) | [한국어](README-ko.md) | [हिन्दी](README-hi.md) | [Español](README-es.md) | [Português](README-pt.md) | [Français](README-fr.md) | [Deutsch](README-de.md) | [Русский](README-ru.md)

面向 **DeepSeek Harness（DSH 0.3/0.4.x）** 的本地哈希链审计日志插件，作为 PerryLink **Trust Suite** 的审计完整性与保留权威：提供防篡改追加、全链完整性校验、前缀保留裁剪、只读 CUA 操作/审批证据桥与 SIEM 友好 JSONL/JSON 导出（纯 Host、零第三方依赖）。

## 安装

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **兼容性**：DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0`（兼容 `0.4.1-alpha.1` 默认 PTC 模式），Node.js `^24.22.3 || >=26.13.1`。
- **Trust Suite 协同**：与 `dsh-permission-rules`、`dsh-auto-review`、`dsh-review-inbox`、`dsh-review-lenses` 通过宿主事件契约独立协同（详见 [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)）。

## 工具与接口

本插件为纯 Host 工具/CLI 插件（无独立 Web UI），提供 4 个模型工具、1 个 Host 服务与 1 个 CLI：

| 工具 / 接口 | 类型 | 用途 |
| --- | --- | --- |
| `audit_log_append` | 模型工具 | 追加带哈希链的审计事件（禁止调用方回填时间）。 |
| `audit_log_verify` | 模型工具 | 校验哈希链、序列连续性、保留锚点（`anchor`）与链头（`head`）一致性。 |
| `audit_log_export` | 模型工具 | 导出 SIEM 友好的 JSONL / JSON 审计记录。 |
| `audit_log_tail` | 模型工具 | 查看最新若干条审计日志。 |
| `ctx.auditLog` | Host 服务 | 供其他插件调用的内部审计写入、校验与 `prune()` 接口。 |
| `dsh-audit-log` | CLI | 命令行审计查询、校验与导出入口（`./bin/dsh-audit-log.mjs`）。 |

## 典型用法

1. **完整性巡检**：在对话中调用 `audit_log_verify` 核对整链哈希与锚点，并用 `audit_log_tail` 汇总最近事件。
2. **自动采集与只读证据桥**：默认启用 `autoIngest` 与 `cuaIngest`，自动记录 `permissionRules/*`、`autoReview/verdict` 以及 CUA 操作/审批结构化元数据。
3. **SIEM 归档导出**：通过 `audit_log_export` 或 `dsh-audit-log` CLI 导出 JSONL/JSON 供外部审计系统归档分析。

## 配置

所有配置项均可选，默认值如下；完整参数说明与校验失败原因码见 [docs/configuration.md](docs/configuration.md)：

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `autoIngest` | `true` | 自动记录 `permissionRules/decision`、`permissionRules/network` 与 `autoReview/verdict` 事件。 |
| `cuaIngest` | `true` | 只读观察 `cua/operation-submit` 与 `user-questions/request` 的结构化元数据。 |
| `maxEntries` | `10000` | 最大保留条数，超出时从最旧连续前缀裁剪并更新锚点。 |
| `retentionDays` | `0` | 按天保留阈值（`0` 表示不按天裁剪）。 |
| `maxEvidenceBytes` | `16384` | 单条审计记录 `evidence` 字段的最大字节数。 |
| `maxDetailBytes` | `65536` | 单条 `detail` 规范化哈希计算前的最大字节数。 |
| `exportLimit` | `1000` | 单次 `audit_log_export` 默认最大导出条数。 |

## 安全与隐私

- **零外联纯本地**：仅读写 `$DSH_HOME/audit-log/`（`audit.jsonl`、`audit.jsonl.state.json`、`audit.jsonl.lock`），不发起任何网络请求或模型调用。
- **只读 CUA 边界与 Fail-Closed 保护**：不监听含输入正文的 `cua/operation-prepare`，不记录输入正文、剪贴板或截图；`detail` 仅保存 `detailHash` 不落明文；已裁剪日志的状态文件若丢失，`verify` 报 `missing-anchor` 且拒绝继续写入。

## 更多文档与许可

- 中文市场说明：[docs/MARKET-zh.md](docs/MARKET-zh.md)
- 英文市场说明：[docs/MARKET-en.md](docs/MARKET-en.md)
- 参数与失败码说明：[docs/configuration.md](docs/configuration.md) · Trust Suite 契约：[docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- 实拍截图分镜计划：[docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- 开源协议：Apache-2.0（详见 [LICENSE](LICENSE)）
