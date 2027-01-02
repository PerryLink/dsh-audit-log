# dsh-audit-log

[简体中文](README.md) | [English](README-en.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md) | [한국어](README-ko.md) | [हिन्दी](README-hi.md) | [Español](README-es.md) | [Português](README-pt.md) | [Français](README-fr.md) | **Deutsch** | [Русский](README-ru.md)

Lokales Hash-Chain-Audit-Log-Plugin für **DeepSeek Harness (DSH 0.3/0.4.x)** als Integritäts- und Aufbewahrungsinstanz der PerryLink **Trust Suite**: manipulationssicheres Anhängen, Vollketten-Prüfung, Präfix-Kürzung, schreibgeschützte CUA-Nachweisbrücke und SIEM-freundlicher JSONL/JSON-Export (reines Host-Plugin, keine Laufzeitabhängigkeiten).

## Installation

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **Kompatibilität**: DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0` (kompatibel mit dem Standard-PTC-Modus von `0.4.1-alpha.1`), Node.js `^24.22.3 || >=26.13.1`.
- **Trust-Suite-Integration**: Arbeitet unabhängig mit `dsh-permission-rules`, `dsh-auto-review`, `dsh-review-inbox` und `dsh-review-lenses` über Host-Event-Verträge zusammen (siehe [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)).

## Werkzeuge & Schnittstellen

Reines Host-Tool/CLI-Plugin (ohne eigene Web UI) mit 4 Modellwerkzeugen, 1 Host-Dienst und 1 CLI:

| Werkzeug / Schnittstelle | Typ | Beschreibung |
| --- | --- | --- |
| `audit_log_append` | Modellwerkzeug | Hängt ein Hash-verkettetes Audit-Ereignis an (Rückdatierung unzulässig). |
| `audit_log_verify` | Modellwerkzeug | Prüft Hash-Kette, Sequenzfolge, `anchor` und `head`. |
| `audit_log_export` | Modellwerkzeug | Exportiert SIEM-kompatible JSONL-/JSON-Audit-Datensätze. |
| `audit_log_tail` | Modellwerkzeug | Zeigt die neuesten Audit-Einträge an. |
| `ctx.auditLog` | Host-Dienst | Interne API für Schreiben, Prüfen und `prune()` für andere Host-Plugins. |
| `dsh-audit-log` | CLI | Kommandozeilen-Einstieg für Abfrage, Prüfung und Export (`./bin/dsh-audit-log.mjs`). |

## Typischer Ablauf

1. **Integritätsprüfung**: Mit `audit_log_verify` die gesamte Kette prüfen und mit `audit_log_tail` aktuelle Einträge einsehen.
2. **Automatische Erfassung & CUA-Brücke**: Mit standardmäßig aktiviertem `autoIngest` / `cuaIngest` werden `permissionRules/*`, `autoReview/verdict` und strukturierte CUA-Metadaten erfasst.
3. **SIEM-Export**: Über `audit_log_export` oder die CLI `dsh-audit-log` als JSONL/JSON exportieren.

## Konfiguration

Alle Schlüssel sind optional; vollständige Parameter und Fehlercodes siehe [docs/configuration.md](docs/configuration.md):

| Schlüssel | Standard | Beschreibung |
| --- | --- | --- |
| `autoIngest` | `true` | Erfasst automatisch `permissionRules/decision`, `permissionRules/network` und `autoReview/verdict`. |
| `cuaIngest` | `true` | Beobachtet schreibgeschützt strukturierte Metadaten aus `cua/operation-submit` und `user-questions/request`. |
| `maxEntries` | `10000` | Maximale Eintragszahl; kürzt das älteste Präfix und aktualisiert den Anker. |
| `retentionDays` | `0` | Aufbewahrung in Tagen (`0` deaktiviert zeitbasierte Kürzung). |
| `maxEvidenceBytes` | `16384` | Maximale Bytegröße für `evidence` je Eintrag. |
| `maxDetailBytes` | `65536` | Maximale Bytegröße für `detail` vor Berechnung von `detailHash`. |
| `exportLimit` | `1000` | Standard-Maximalzahl der Einträge pro `audit_log_export`-Aufruf. |

## Sicherheit & Datenschutz

- **Keine ausgehenden Verbindungen**: Greift ausschließlich lokal auf `$DSH_HOME/audit-log/` zu, ohne Netzwerk- oder Modellaufrufe.
- **Schreibgeschützte CUA-Grenze & Fail-Closed**: Abonniert niemals `cua/operation-prepare`, speichert keine Eingabetexte, Zwischenablagen oder Screenshots; `detail` wird nur als `detailHash` gespeichert, und fehlende Statusdateien nach Kürzung schlagen mit `missing-anchor` fehl.

## Dokumentation & Lizenz

- Chinesische Marktbeschreibung: [docs/MARKET-zh.md](docs/MARKET-zh.md)
- Englische Marktbeschreibung: [docs/MARKET-en.md](docs/MARKET-en.md)
- Konfiguration: [docs/configuration.md](docs/configuration.md) · Trust Suite: [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- Screenshot-Storyboard: [docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- Lizenz: Apache-2.0 (siehe [LICENSE](LICENSE))
