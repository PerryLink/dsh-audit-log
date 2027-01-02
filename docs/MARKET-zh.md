# Audit Log 市场说明（中文）

## 一句话定位

`dsh-audit-log` 是 PerryLink **Trust Suite** 的本地哈希链审计权威插件，为 **DeepSeek Harness（DSH 0.3/0.4.x）** 提供防篡改审计追加、完整性校验、前缀保留裁剪、只读 CUA 操作/审批元数据采集与 SIEM 友好 JSONL/JSON 导出（纯 Host、零第三方依赖）。

## 核心能力

- **防篡改哈希链与本地锚点**：每条记录以 `sha256((prev ?? '') + '\n' + canonical(payload))` 串联并落盘至 `$DSH_HOME/audit-log/audit.jsonl`，配合 `audit.jsonl.state.json` 的 `anchor` 与 `head` 检出删行、调序、篡改载荷与尾部截断。
- **自动事件采集与只读 CUA 证据桥**：`autoIngest: true` 自动记录 `permissionRules/*` 与 `autoReview/verdict`；`cuaIngest: true` 只读观察 `cua/operation-submit` 与 `user-questions/request` 的结构化元数据，不拦截、不否决，不记录输入正文或截图。
- **细粒度保留与体积边界**：支持 `maxEntries`、`retentionDays` 前缀裁剪并同步刷新锚点；`detail` 仅存 `detailHash` 不落明文，`maxEvidenceBytes` / `maxDetailBytes` 控制单条体积上限。
- **工具 + Host 服务 + CLI 三栖入口**：暴露 `audit_log_append`、`audit_log_verify`、`audit_log_export`、`audit_log_tail` 四个模型工具、`ctx.auditLog` Host 服务与 `dsh-audit-log` 命令行工具。

## 为什么选择它

- **零外联纯本地、Fail-Closed 保护**：仅读写本地 `$DSH_HOME/audit-log/` 目录；若已裁剪日志的状态文件丢失，`verify` 明确报 `missing-anchor` 并拒绝继续写入。
- **Trust Suite 无侵入协同**：与 `dsh-permission-rules`、`dsh-auto-review`、`dsh-review-inbox`、`dsh-review-lenses` 独立部署、通过宿主事件契约协同（详见 [TRUST-SUITE.md](TRUST-SUITE.md)）。

## 安装与配置

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

全部 7 个配置项（`autoIngest`、`cuaIngest`、`maxEntries`、`retentionDays`、`maxEvidenceBytes`、`maxDetailBytes`、`exportLimit`）均可选，参数详解见 [configuration.md](configuration.md)。

## 兼容性与许可

- **DSH 版本**：`>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0`（兼容 `0.4.1-alpha.1` 默认 PTC 模式）
- **Node.js 版本**：`^24.22.3 || >=26.13.1`
- **开源协议**：Apache-2.0（详见 [LICENSE](../LICENSE)）
