# dsh-audit-log 实拍截图分镜脚本（Screenshot Storyboard）

> **当前状态**：本插件为纯 Host 工具/CLI 插件（无独立 Web UI），11 语 README 暂不嵌入占位 `<img>`；待后续在本地 DSH 桌面端完成 `1440×900` 实拍截图后再回填。
> **建议落盘目录**：`C:\dshcap\dsh-audit-log\`

## 计划分镜（1440×900 PNG，脱敏演示数据）

| 序号 | 目标文件名 | 场景主题 | 展示要素 | 脱敏要求 |
| --- | --- | --- | --- | --- |
| 1 | `01-verify-and-tail.png` | 哈希链完整性校验与尾部巡检 | 在 DSH 对话中调用 `audit_log_verify` 与 `audit_log_tail`，展示 `ok: true`、`anchor`/`head` 摘要与最近 10 条脱敏事件 | 使用测试 profile，确保事件中无个人路径或真实账号 |
| 2 | `02-siem-export.png` | SIEM JSONL/JSON 导出与 CLI 核验 | 展示 `audit_log_export` 或 `dsh-audit-log` CLI 导出结构化 JSONL，可见 `seq`、`prev`、`hash` 与 `detailHash` | 确认导出样例为合成审计事件 |
| 3 | `03-tamper-detect.png` | 篡改定位（`firstBad`）演示 | 展示人为改动测试副本单行后，`audit_log_verify` 返回 `ok: false` 与精确故障定位字段 | 仅在临时沙箱目录演示，不影响正式日志 |

## 实拍验收清单

1. 分辨率统一 `1440×900`，PNG 无裁切、无系统通知弹窗遮挡。
2. 确认所有日志路径与主体标识均已脱敏后，再拷入 `docs/screenshots/` 并同步更新 11 语 README。
