# dsh-audit-log

[简体中文](README.md) | [English](README-en.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md) | [한국어](README-ko.md) | [हिन्दी](README-hi.md) | **Español** | [Português](README-pt.md) | [Français](README-fr.md) | [Deutsch](README-de.md) | [Русский](README-ru.md)

Plugin de registro de auditoría local con cadena de hashes para **DeepSeek Harness (DSH 0.3/0.4.x)**, autoridad de integridad y retención de **Trust Suite** de PerryLink: inserción a prueba de manipulaciones, verificación completa, poda por prefijo, puente de evidencia CUA de solo lectura y exportación JSONL/JSON compatible con SIEM (solo Host, cero dependencias).

## Instalación

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **Compatibilidad**: DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0` (compatible con el modo PTC predeterminado de `0.4.1-alpha.1`), Node.js `^24.22.3 || >=26.13.1`.
- **Interoperabilidad Trust Suite**: Coordina de forma independiente con `dsh-permission-rules`, `dsh-auto-review`, `dsh-review-inbox` y `dsh-review-lenses` mediante contratos de eventos del host (ver [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)).

## Herramientas e interfaces

Plugin solo Host de herramientas/CLI (sin Web UI independiente) con 4 herramientas de modelo, 1 servicio Host y 1 CLI:

| Herramienta / Interfaz | Tipo | Descripción |
| --- | --- | --- |
| `audit_log_append` | Herramienta | Añade un evento de auditoría encadenado por hash (sin fechas retroactivas). |
| `audit_log_verify` | Herramienta | Verifica integridad de la cadena, continuidad de secuencia, `anchor` y `head`. |
| `audit_log_export` | Herramienta | Exporta registros de auditoría JSONL / JSON listos para SIEM. |
| `audit_log_tail` | Herramienta | Muestra las entradas de auditoría más recientes. |
| `ctx.auditLog` | Servicio Host | API interna de escritura, verificación y `prune()` para otros plugins Host. |
| `dsh-audit-log` | CLI | Utilidad de línea de comandos para consulta, verificación y exportación (`./bin/dsh-audit-log.mjs`). |

## Flujo habitual

1. **Verificación de integridad**: Ejecuta `audit_log_verify` para validar toda la cadena y `audit_log_tail` para revisar los eventos recientes.
2. **Captura automática y puente CUA**: Con `autoIngest` y `cuaIngest` activos por defecto, se registran `permissionRules/*`, `autoReview/verdict` y metadatos estructurados de CUA.
3. **Exportación SIEM**: Usa `audit_log_export` o el CLI `dsh-audit-log` para exportar JSONL/JSON.

## Configuración

Todas las claves son opcionales; consulta detalles y códigos de error en [docs/configuration.md](docs/configuration.md):

| Clave | Valor por defecto | Descripción |
| --- | --- | --- |
| `autoIngest` | `true` | Registra automáticamente `permissionRules/decision`, `permissionRules/network` y `autoReview/verdict`. |
| `cuaIngest` | `true` | Observa en solo lectura metadatos estructurados de `cua/operation-submit` y `user-questions/request`. |
| `maxEntries` | `10000` | Máximo de entradas retenidas; poda el prefijo más antiguo y actualiza el ancla. |
| `retentionDays` | `0` | Retención en días (`0` desactiva la poda por antigüedad). |
| `maxEvidenceBytes` | `16384` | Tamaño máximo en bytes del campo `evidence` por entrada. |
| `maxDetailBytes` | `65536` | Tamaño máximo en bytes de `detail` antes de calcular `detailHash`. |
| `exportLimit` | `1000` | Límite máximo por defecto de entradas en `audit_log_export`. |

## Seguridad y privacidad

- **Cero llamadas salientes**: Solo accede localmente a `$DSH_HOME/audit-log/`, sin peticiones de red ni llamadas a modelos.
- **Puente CUA de solo lectura y Fail-Closed**: Nunca se suscribe a `cua/operation-prepare` ni guarda texto introducido, portapapeles o capturas; `detail` solo persiste `detailHash`, y la ausencia del estado tras una poda falla cerrado con `missing-anchor`.

## Documentación y licencia

- Ficha de mercado en chino: [docs/MARKET-zh.md](docs/MARKET-zh.md)
- Ficha de mercado en inglés: [docs/MARKET-en.md](docs/MARKET-en.md)
- Configuración: [docs/configuration.md](docs/configuration.md) · Trust Suite: [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- Plan de capturas de pantalla: [docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- Licencia: Apache-2.0 (ver [LICENSE](LICENSE))
