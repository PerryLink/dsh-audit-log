# dsh-audit-log

[简体中文](README.md) | [English](README-en.md) | **繁體中文** | [日本語](README-ja.md) | [한국어](README-ko.md) | [हिन्दी](README-hi.md) | [Español](README-es.md) | [Português](README-pt.md) | [Français](README-fr.md) | [Deutsch](README-de.md) | [Русский](README-ru.md)

面向 **DeepSeek Harness（DSH 0.3/0.4.x）** 的本地雜湊鏈稽核日誌外掛，作為 PerryLink **Trust Suite** 的稽核完整性與保留權威：提供防竄改追加、全鏈完整性校驗、前綴保留裁剪、唯讀 CUA 操作/審批證據橋與 SIEM 友善 JSONL/JSON 匯出（純 Host、零第三方相依）。

## 安裝

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **相容性**：DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0`（相容 `0.4.1-alpha.1` 預設 PTC 模式），Node.js `^24.22.3 || >=26.13.1`。
- **Trust Suite 協同**：與 `dsh-permission-rules`、`dsh-auto-review`、`dsh-review-inbox`、`dsh-review-lenses` 透過宿主事件契約獨立協同（詳見 [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)）。

## 工具與介面

本外掛為純 Host 工具/CLI 外掛（無獨立 Web UI），提供 4 個模型工具、1 個 Host 服務與 1 個 CLI：

| 工具 / 介面 | 類型 | 用途 |
| --- | --- | --- |
| `audit_log_append` | 模型工具 | 追加帶雜湊鏈的稽核事件（禁止呼叫方回填時間）。 |
| `audit_log_verify` | 模型工具 | 校驗雜湊鏈、序列連續性、保留錨點（`anchor`）與鏈頭（`head`）一致性。 |
| `audit_log_export` | 模型工具 | 匯出 SIEM 友善的 JSONL / JSON 稽核紀錄。 |
| `audit_log_tail` | 模型工具 | 檢視最新若干筆稽核日誌。 |
| `ctx.auditLog` | Host 服務 | 供其他外掛呼叫的內部稽核寫入、校驗與 `prune()` 介面。 |
| `dsh-audit-log` | CLI | 命令列稽核查詢、校驗與匯出入口（`./bin/dsh-audit-log.mjs`）。 |

## 典型用法

1. **完整性巡檢**：呼叫 `audit_log_verify` 核對整鏈雜湊與錨點，並用 `audit_log_tail` 彙整最近事件。
2. **自動採集與唯讀證據橋**：預設啟用 `autoIngest` 與 `cuaIngest`，自動記錄 `permissionRules/*`、`autoReview/verdict` 及 CUA 操作/審批結構化中繼資料。
3. **SIEM 歸檔匯出**：透過 `audit_log_export` 或 `dsh-audit-log` CLI 匯出 JSONL/JSON 供外部稽核系統分析。

## 設定

所有設定項皆可選，預設值如下；完整參數與校驗失敗碼見 [docs/configuration.md](docs/configuration.md)：

| 鍵 | 預設值 | 說明 |
| --- | --- | --- |
| `autoIngest` | `true` | 自動記錄 `permissionRules/decision`、`permissionRules/network` 與 `autoReview/verdict`。 |
| `cuaIngest` | `true` | 唯讀觀察 `cua/operation-submit` 與 `user-questions/request` 的結構化中繼資料。 |
| `maxEntries` | `10000` | 最大保留筆數，超出時從最舊連續前綴裁剪並更新錨點。 |
| `retentionDays` | `0` | 依天數保留門檻（`0` 表示不依天裁剪）。 |
| `maxEvidenceBytes` | `16384` | 單筆 `evidence` 欄位的最大位元組數。 |
| `maxDetailBytes` | `65536` | 單筆 `detail` 計算 `detailHash` 前的最大位元組數。 |
| `exportLimit` | `1000` | 單次 `audit_log_export` 預設最大匯出筆數。 |

## 安全與隱私

- **零外聯純本地**：僅讀寫 `$DSH_HOME/audit-log/`，不發起任何網路請求或模型呼叫。
- **唯讀 CUA 邊界與 Fail-Closed 保護**：不監聽 `cua/operation-prepare`，不記錄輸入正文、剪貼簿或截圖；`detail` 僅存 `detailHash`；已裁剪日誌若遺失狀態檔，則報 `missing-anchor` 並拒絕續寫。

## 更多文件與授權

- 中文市場說明：[docs/MARKET-zh.md](docs/MARKET-zh.md)
- 英文市場說明：[docs/MARKET-en.md](docs/MARKET-en.md)
- 參數說明：[docs/configuration.md](docs/configuration.md) · Trust Suite 契約：[docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- 實拍截圖分鏡計畫：[docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- 開源授權：Apache-2.0（詳見 [LICENSE](LICENSE)）
