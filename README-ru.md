# dsh-audit-log

[简体中文](README.md) | [English](README-en.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md) | [한국어](README-ko.md) | [हिन्दी](README-hi.md) | [Español](README-es.md) | [Português](README-pt.md) | [Français](README-fr.md) | [Deutsch](README-de.md) | **Русский**

Локальный плагин журнала аудита с хеш-цепочкой для **DeepSeek Harness (DSH 0.3/0.4.x)**, отвечающий за целостность и хранение в **Trust Suite** от PerryLink: защищённая от подделки запись, проверка всей цепи, префиксная ротация, мост CUA-метаданных только для чтения и SIEM-экспорт JSONL/JSON (только Host, без внешних зависимостей).

## Установка

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **Совместимость**: DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0` (совместимо с режимом PTC по умолчанию в `0.4.1-alpha.1`), Node.js `^24.22.3 || >=26.13.1`.
- **Совместимость Trust Suite**: Независимо взаимодействует с `dsh-permission-rules`, `dsh-auto-review`, `dsh-review-inbox` и `dsh-review-lenses` через хост-контракты событий (см. [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)).

## Инструменты и интерфейсы

Плагин только для Host (без отдельного Web UI) с 4 инструментами модели, 1 Host-сервисом и 1 CLI:

| Инструмент / Интерфейс | Тип | Описание |
| --- | --- | --- |
| `audit_log_append` | Инструмент | Добавляет событие аудита с хеш-цепочкой (задним числом запись запрещена). |
| `audit_log_verify` | Инструмент | Проверяет целостность хеш-цепи, последовательность, `anchor` и `head`. |
| `audit_log_export` | Инструмент | Экспортирует записи аудита в формате JSONL / JSON для SIEM. |
| `audit_log_tail` | Инструмент | Показывает последние записи журнала аудита. |
| `ctx.auditLog` | Host-сервис | Внутренний API записи, проверки и `prune()` для других Host-плагинов. |
| `dsh-audit-log` | CLI | Утилита командной строки для просмотра, проверки и экспорта (`./bin/dsh-audit-log.mjs`). |

## Типовой сценарий

1. **Проверка целостности**: Вызовите `audit_log_verify` для проверки цепочки и `audit_log_tail` для просмотра последних событий.
2. **Автосбор и мост CUA**: При включённых по умолчанию `autoIngest` и `cuaIngest` автоматически фиксируются `permissionRules/*`, `autoReview/verdict` и структурированные метаданные CUA.
3. **Экспорт в SIEM**: Выгружайте JSONL/JSON через `audit_log_export` или CLI `dsh-audit-log`.

## Конфигурация

Все ключи необязательны; подробные параметры и коды ошибок см. в [docs/configuration.md](docs/configuration.md):

| Ключ | По умолчанию | Описание |
| --- | --- | --- |
| `autoIngest` | `true` | Автоматически записывает `permissionRules/decision`, `permissionRules/network` и `autoReview/verdict`. |
| `cuaIngest` | `true` | В режиме только чтения фиксирует структурированные метаданные `cua/operation-submit` и `user-questions/request`. |
| `maxEntries` | `10000` | Максимум записей; при превышении усекает старейший префикс и обновляет якорь. |
| `retentionDays` | `0` | Срок хранения в днях (`0` отключает очистку по возрасту). |
| `maxEvidenceBytes` | `16384` | Максимальный размер поля `evidence` на запись в байтах. |
| `maxDetailBytes` | `65536` | Максимальный размер `detail` в байтах до расчёта `detailHash`. |
| `exportLimit` | `1000` | Лимит записей по умолчанию для `audit_log_export`. |

## Безопасность и приватность

- **Без исходящего трафика**: Читает и пишет только в `$DSH_HOME/audit-log/` локально, без сетевых запросов и вызовов моделей.
- **Только чтение CUA и Fail-Closed**: Не подписывается на `cua/operation-prepare`, не сохраняет вводимый текст, буфер обмена или скриншоты; `detail` хранится только как `detailHash`, а потеря файла состояния после усечения блокирует запись ошибкой `missing-anchor`.

## Документация и лицензия

- Описание для маркета (китайский): [docs/MARKET-zh.md](docs/MARKET-zh.md)
- Описание для маркета (английский): [docs/MARKET-en.md](docs/MARKET-en.md)
- Конфигурация: [docs/configuration.md](docs/configuration.md) · Trust Suite: [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- План скриншотов: [docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- Лицензия: Apache-2.0 (см. [LICENSE](LICENSE))
