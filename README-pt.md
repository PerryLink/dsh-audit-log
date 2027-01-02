# dsh-audit-log

[简体中文](README.md) | [English](README-en.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md) | [한국어](README-ko.md) | [हिन्दी](README-hi.md) | [Español](README-es.md) | **Português** | [Français](README-fr.md) | [Deutsch](README-de.md) | [Русский](README-ru.md)

Plugin local de log de auditoria em cadeia de hashes para **DeepSeek Harness (DSH 0.3/0.4.x)**, atuando como autoridade de integridade e retenção do **Trust Suite** da PerryLink: inclusão à prova de adulteração, verificação completa, poda por prefixo, ponte de evidências CUA somente leitura e exportação JSONL/JSON para SIEM (somente Host, zero dependências).

## Instalação

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **Compatibilidade**: DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0` (compatível com o modo PTC padrão de `0.4.1-alpha.1`), Node.js `^24.22.3 || >=26.13.1`.
- **Interoperabilidade Trust Suite**: Opera de forma independente com `dsh-permission-rules`, `dsh-auto-review`, `dsh-review-inbox` e `dsh-review-lenses` via contratos de eventos do host (ver [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)).

## Ferramentas e interfaces

Plugin somente Host de ferramentas/CLI (sem Web UI própria) com 4 ferramentas de modelo, 1 serviço Host e 1 CLI:

| Ferramenta / Interface | Tipo | Descrição |
| --- | --- | --- |
| `audit_log_append` | Ferramenta | Adiciona evento de auditoria encadeado por hash (sem retrodatação). |
| `audit_log_verify` | Ferramenta | Verifica integridade da cadeia, continuidade de sequência, `anchor` e `head`. |
| `audit_log_export` | Ferramenta | Exporta registros de auditoria JSONL / JSON compatíveis com SIEM. |
| `audit_log_tail` | Ferramenta | Exibe as entradas mais recentes do log de auditoria. |
| `ctx.auditLog` | Serviço Host | API interna de escrita, verificação e `prune()` para outros plugins Host. |
| `dsh-audit-log` | CLI | Utilitário de linha de comando para consulta, verificação e exportação (`./bin/dsh-audit-log.mjs`). |

## Fluxo típico

1. **Checagem de integridade**: Execute `audit_log_verify` para validar toda a cadeia e `audit_log_tail` para inspecionar eventos recentes.
2. **Coleta automática e ponte CUA**: Com `autoIngest` e `cuaIngest` ativos por padrão, registra `permissionRules/*`, `autoReview/verdict` e metadados estruturados de CUA.
3. **Exportação SIEM**: Utilize `audit_log_export` ou o CLI `dsh-audit-log` para exportar JSONL/JSON.

## Configuração

Todas as chaves são opcionais; detalhes e códigos de erro em [docs/configuration.md](docs/configuration.md):

| Chave | Padrão | Descrição |
| --- | --- | --- |
| `autoIngest` | `true` | Registra automaticamente `permissionRules/decision`, `permissionRules/network` e `autoReview/verdict`. |
| `cuaIngest` | `true` | Observa em modo somente leitura metadados estruturados de `cua/operation-submit` e `user-questions/request`. |
| `maxEntries` | `10000` | Máximo de entradas retidas; poda o prefixo mais antigo e atualiza a âncora. |
| `retentionDays` | `0` | Limite de retenção em dias (`0` desativa a poda por idade). |
| `maxEvidenceBytes` | `16384` | Tamanho máximo em bytes do campo `evidence` por entrada. |
| `maxDetailBytes` | `65536` | Tamanho máximo em bytes de `detail` antes de calcular `detailHash`. |
| `exportLimit` | `1000` | Limite padrão de entradas retornadas por `audit_log_export`. |

## Segurança e privacidade

- **Zero chamadas externas**: Lê e grava apenas em `$DSH_HOME/audit-log/`, sem requisições de rede ou chamadas de modelo.
- **Ponte CUA somente leitura e Fail-Closed**: Nunca assina `cua/operation-prepare` nem salva textos digitados, área de transferência ou capturas de tela; `detail` grava apenas `detailHash` e a ausência do arquivo de estado em log podado falha fechado com `missing-anchor`.

## Documentação e licença

- Ficha de mercado em chinês: [docs/MARKET-zh.md](docs/MARKET-zh.md)
- Ficha de mercado em inglês: [docs/MARKET-en.md](docs/MARKET-en.md)
- Configuração: [docs/configuration.md](docs/configuration.md) · Trust Suite: [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- Roteiro de capturas de tela: [docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- Licença: Apache-2.0 (consulte [LICENSE](LICENSE))
