# dsh-audit-log

[简体中文](README.md) | [English](README-en.md) | [繁體中文](README-zh-TW.md) | **日本語** | [한국어](README-ko.md) | [हिन्दी](README-hi.md) | [Español](README-es.md) | [Português](README-pt.md) | [Français](README-fr.md) | [Deutsch](README-de.md) | [Русский](README-ru.md)

**DeepSeek Harness（DSH 0.3/0.4.x）** 向けのローカル・ハッシュチェーン監査ログプラグイン。PerryLink **Trust Suite** の監査整合性・保持管理の中核として、改ざん検知付き追記、全チェーン検証、先頭トリミング、読取専用 CUA 操作／承認証跡ブリッジ、SIEM 向け JSONL/JSON エクスポートを提供します（Host 専用・ランタイム依存ゼロ）。

## インストール

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **互換性**：DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0`（`0.4.1-alpha.1` デフォルト PTC モード対応）、Node.js `^24.22.3 || >=26.13.1`。
- **Trust Suite 連携**：`dsh-permission-rules`、`dsh-auto-review`、`dsh-review-inbox`、`dsh-review-lenses` とホストイベント契約経由で連携します（[docs/TRUST-SUITE.md](docs/TRUST-SUITE.md) 参照）。

## ツールとインターフェース

独立した Web UI を持たない Host 専用プラグインで、4 つのモデルツール・1 つの Host サービス・1 つの CLI を提供します。

| ツール / インターフェース | 種別 | 用途 |
| --- | --- | --- |
| `audit_log_append` | モデルツール | ハッシュチェーン付き監査イベントを追記（呼出元の時刻改ざん不可）。 |
| `audit_log_verify` | モデルツール | ハッシュチェーン、連番、`anchor`、`head` の整合性を検証。 |
| `audit_log_export` | モデルツール | SIEM 向け JSONL / JSON 監査レコードをエクスポート。 |
| `audit_log_tail` | モデルツール | 最新の監査ログエントリを表示。 |
| `ctx.auditLog` | Host サービス | 他プラグイン向けの内部記録・検証・`prune()` API。 |
| `dsh-audit-log` | CLI | コマンドライン検索・検証・エクスポート（`./bin/dsh-audit-log.mjs`）。 |

## 主な使い方

1. **整合性チェック**：`audit_log_verify` でチェーン全体とアンカーを検証し、`audit_log_tail` で直近イベントを確認します。
2. **自動記録と CUA 証跡ブリッジ**：既定で `autoIngest` / `cuaIngest` が有効になり、`permissionRules/*`、`autoReview/verdict`、CUA 操作／承認メタデータを自動記録します。
3. **SIEM アーカイブ**：`audit_log_export` または `dsh-audit-log` CLI で JSONL/JSON を出力します。

## 設定

すべての設定キーは任意です。詳細は [docs/configuration.md](docs/configuration.md) を参照してください。

| キー | 既定値 | 説明 |
| --- | --- | --- |
| `autoIngest` | `true` | `permissionRules/decision`、`permissionRules/network`、`autoReview/verdict` を自動記録。 |
| `cuaIngest` | `true` | `cua/operation-submit` と `user-questions/request` の構造化メタデータを読取専用で記録。 |
| `maxEntries` | `10000` | 最大保持件数。超過時は最古の連続先頭を切り詰めアンカーを更新。 |
| `retentionDays` | `0` | 日数ベースの保持閾値（`0` で無効）。 |
| `maxEvidenceBytes` | `16384` | 1 エントリあたりの `evidence` 最大バイト数。 |
| `maxDetailBytes` | `65536` | `detailHash` 計算前の `detail` 最大バイト数。 |
| `exportLimit` | `1000` | 1 回の `audit_log_export` 既定最大出力件数。 |

## セキュリティとプライバシー

- **外部通信ゼロ**：`$DSH_HOME/audit-log/` のみローカル読み書きを行い、外部通信やモデル呼び出しは一切行いません。
- **読取専用 CUA 境界と Fail-Closed**：`cua/operation-prepare` は購読せず、入力本文・クリップボード・スクリーンショットを保存しません。`detail` は `detailHash` のみ保存し、トリミング済みログの状態ファイル欠損時は `missing-anchor` で書き込みを拒否します。

## ドキュメントとライセンス

- 中国語マーケット説明：[docs/MARKET-zh.md](docs/MARKET-zh.md)
- 英語マーケット説明：[docs/MARKET-en.md](docs/MARKET-en.md)
- 設定詳細：[docs/configuration.md](docs/configuration.md) · Trust Suite：[docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- スクリーンショット計画：[docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- ライセンス：Apache-2.0（詳細は [LICENSE](LICENSE) を参照）
