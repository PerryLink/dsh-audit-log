# dsh-audit-log

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE) [![DSH plugin](https://img.shields.io/badge/dsh--plugin-✅-green)](https://github.com/topics/dsh-plugin)

简体中文 | [English](README-en.md)

**面向 DeepSeek Harness 的本地哈希链审计日志插件：防篡改追加、完整性校验、前缀保留裁剪、只读 CUA 操作/审批证据桥与 SIEM 友好 JSONL/JSON 导出（纯 Host、零依赖）。**

<!-- automd:compat -->
DSH `>=0.4.0-rc.1 <0.5.0-0`（兼容 `0.4.1-alpha.1` PTC 默认模式） · Node `^24.22.3 || >=26.13.1` · Apache-2.0 · 零运行时依赖
<!-- /automd:compat -->

<!-- automd:npm-downloads -->
> npm 累计下载量：**557**（2026-12-19 至 2026-12-21，[官方 API 核验](https://api.npmjs.org/downloads/point/2026-12-19:2026-12-21/dsh-audit-log)；npm 官方口径，含 CI/镜像/爬虫）
<!-- /automd:npm-downloads -->


### 装完后第一句试试

> 调用 `audit_log_verify` 校验当前审计日志的哈希链完整性，并用 `audit_log_tail` 汇总最近 10 条事件。

## 简介

`dsh-audit-log` 是 PerryLink **Trust Suite** 的审计完整性与保留权威：所有事件以 JSONL 追加落盘至 `$DSH_HOME/audit-log/`，每条记录通过 `sha256(prev + '\n' + canonical(payload))` 串联成哈希链，并由本地状态快照记录保留锚点（`anchor`）与链头（`head`）。插件同时向其他 Host 插件提供 `ctx.auditLog` 服务，向模型暴露 4 个审计工具，并提供 `dsh-audit-log` CLI；挂载时默认自动采集 `permissionRules/*`、`autoReview/verdict` 以及 CUA 操作与审批元数据。

## 快速上手

1. 安装插件：

```sh
dsh plugin --profile <profile> add dsh-audit-log
```

2. 验证插件已挂载进 profile：

```sh
# macOS / Linux
dsh --profile <profile> --dump-config | grep dsh-audit-log
# Windows PowerShell
dsh --profile <profile> --dump-config | Select-String dsh-audit-log
```

3. 运行本地测试套件验证哈希链与生命周期，或在对话中直接试一句：`检查当前审计日志的哈希链完整性，并汇总最近 10 条事件`：

```sh
npm test
```

卸载请执行 `dsh plugin --profile <profile> remove dsh-audit-log`。


### 从 DSH Desktop 市场安装

所有 PerryLink 插件均可在 DSH Desktop 内置市场中浏览：**市场 → 来源 → 添加来源 → 粘贴** `https://perrylink-dsh-catalog.perrylink.workers.dev/catalog-source.json` **→ 选中**。安装仍需通过市场的 npm 身份校验与你的确认。

## 核心能力

- **防篡改哈希链与本地锚点**：每条记录携带递增 `seq`、服务端 UTC `ts`、`prev` 与 `hash`；状态文件 `audit.jsonl.state.json` 跟踪 `anchor` 与 `head`，可检出删行、调序、篡改载荷与尾部截断。
- **自动事件采集与只读 CUA 证据桥**：`autoIngest: true` 自动记录 `permissionRules/decision`、`permissionRules/network` 与 `autoReview/verdict`；`cuaIngest: true` 只读观察 `cua/operation-submit` 与 `user-questions/request`（仅记录结构化元数据，不拦截、不否决，不记录输入正文或截图）。
- **细粒度保留与大小边界**：支持按条数（`maxEntries`）与按天（`retentionDays`）从最旧连续前缀裁剪并更新锚点；`detail` 仅保存 `detailHash` 不落明文，`evidence` 与 `detail` 均设体积上限。
- **SIEM 导出与 CLI**：支持通过工具或 `dsh-audit-log` 命令行导出 JSONL/JSON 供外部 SIEM 归档分析。

## 工作原理

事件写入前经跨进程互斥锁（`audit.jsonl.lock`）串行化，对 `detail` 计算规范化哈希（`detailHash`）并对 `evidence` 做 best-effort 脱敏后按 `sha256((prev ?? '') + '\n' + canonical(payload))` 计算链哈希并追加至 `audit.jsonl`，同步刷新 `audit.jsonl.state.json`。`verify` 重算整链哈希并核对 `prev`、`seq`、`anchor` 与 `head`，遇异常返回 `ok: false` 与定位字段 `firstBad` 而不静默掩盖。

## 命令、工具与界面

| 工具 / 接口 | 类型 | 用途 |
|---|---|---|
| `audit_log_append` | 模型工具 | 追加带哈希链的审计事件（禁止调用方回填时间） |
| `audit_log_verify` | 模型工具 | 校验哈希链、序列连续性、保留锚点与链头一致性 |
| `audit_log_export` | 模型工具 | 导出 SIEM 友好的 JSONL / JSON 审计记录 |
| `audit_log_tail` | 模型工具 | 查看最新若干条审计日志 |
| `ctx.auditLog` | Host 服务 | 供其他插件调用的内部审计写入、校验与 `prune()` 接口 |
| `dsh-audit-log` | CLI | 命令行审计查询、校验与导出入口（`./bin/dsh-audit-log.mjs`） |

## 配置

所有配置项均可选，默认值见下；完整参数说明与校验失败原因码见 [docs/configuration.md](docs/configuration.md)。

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

## 安全边界、权限与已知限制

- **零外联纯本地**：仅读写 `$DSH_HOME/audit-log/`（`audit.jsonl`、`audit.jsonl.state.json`、`audit.jsonl.lock`），无任何网络请求或模型调用。
- **CUA 证据桥为只读观察者**：不监听含输入正文的 `cua/operation-prepare`，不记录问题文案、选项或截图，也不能阻止或撤销 CUA 授权；`cua.operation` 仅表明请求已 settle，不伪造操作成败。
- **Fail-Closed 锚点保护**：若已裁剪日志的状态文件丢失，`verify` 报 `missing-anchor` 且拒绝继续写入；脱敏为 best-effort，不等同于专业 DLP。
- **验证边界**：已完成临时 profile 安装验证、Cordis 生命周期与单元测试；尚未在真实 GUI 会话中端到端调用工具。

## 兼容性

- **DeepSeek Harness**：`>=0.4.0-rc.1 <0.5.0-0`（兼容 `0.4.1-alpha.1` PTC 默认模式）
- **Node.js**：`^24.22.3 || >=26.13.1`（纯 ESM、零构建、零第三方依赖）

## 扩展与进阶

其他 Host 插件可通过 Cordis 注入 `auditLog` 服务直接记录自定义事件并触发 `ctx.auditLog.prune()`；跨插件共享事件契约与 Trust Suite 协同方式详见 [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)。

## FAQ

- **删除中间某行或截断日志尾部会被发现吗？**
  会。`audit_log_verify` 会分别以 `prev-mismatch`、`seq-mismatch` 或 `truncated-tail` 精确定位首个损坏位置（`firstBad`）。
- **CUA 证据桥会记录我在桌面输入的密码或截图吗？**
  不会。插件仅监听 `cua/operation-submit` 与 `user-questions/request` 的结构化元数据，不监听 `cua/operation-prepare`，不采集输入正文、剪贴板或截图。
- **`detail` 字段为什么在日志里看不到原文？**
  为防止敏感上下文落盘，`detail` 仅经脱敏与规范化后保存 64 位 `detailHash`，不写入明文。

## 生态与互操作

作为 PerryLink **Trust Suite** 成员，与 `dsh-permission-rules`、`dsh-auto-review`、`dsh-review-inbox` 与 `dsh-review-lenses` 独立部署、通过宿主事件契约协同（不共享存储、不互相 import）。完整 99 个插件清单见 [docs/family.md](docs/family.md)。

## 开发与许可证

- 本地验证：`npm test`（`node --test tests/*.test.mjs`）
- 许可证：Apache-2.0（见 [LICENSE](LICENSE)）

<!-- automd:footer -->
© PerryLink · Apache-2.0 · [GitHub](https://github.com/PerryLink/dsh-audit-log)
<!-- /automd:footer -->
