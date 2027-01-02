# dsh-audit-log

[简体中文](README.md) | [English](README-en.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md) | [한국어](README-ko.md) | [हिन्दी](README-hi.md) | [Español](README-es.md) | [Português](README-pt.md) | **Français** | [Deutsch](README-de.md) | [Русский](README-ru.md)

Plugin local de journal d'audit à chaîne de hachage pour **DeepSeek Harness (DSH 0.3/0.4.x)**, autorité d'intégrité et de rétention de la **Trust Suite** de PerryLink : ajout infalsifiable, vérification complète, élagage par préfixe, pont de preuves CUA en lecture seule et export JSONL/JSON compatible SIEM (Host uniquement, zéro dépendance).

## Installation

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **Compatibilité** : DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0` (compatible avec le mode PTC par défaut de `0.4.1-alpha.1`), Node.js `^24.22.3 || >=26.13.1`.
- **Interopérabilité Trust Suite** : Collabore indépendamment avec `dsh-permission-rules`, `dsh-auto-review`, `dsh-review-inbox` et `dsh-review-lenses` via les contrats d'événements hôte (voir [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)).

## Outils et interfaces

Plugin Host uniquement (sans Web UI dédiée) exposant 4 outils de modèle, 1 service Host et 1 CLI :

| Outil / Interface | Type | Description |
| --- | --- | --- |
| `audit_log_append` | Outil modèle | Ajoute un événement d'audit chaîné par hachage (antidatage interdit). |
| `audit_log_verify` | Outil modèle | Vérifie l'intégrité de la chaîne, la continuité de séquence, `anchor` et `head`. |
| `audit_log_export` | Outil modèle | Exporte des journaux JSONL / JSON adaptés aux SIEM. |
| `audit_log_tail` | Outil modèle | Affiche les entrées d'audit les plus récentes. |
| `ctx.auditLog` | Service Host | API interne d'écriture, vérification et `prune()` pour les plugins Host. |
| `dsh-audit-log` | CLI | Utilitaire en ligne de commande pour consulter, vérifier et exporter (`./bin/dsh-audit-log.mjs`). |

## Utilisation typique

1. **Contrôle d'intégrité** : Appelez `audit_log_verify` pour contrôler toute la chaîne puis `audit_log_tail` pour inspecter les derniers événements.
2. **Collecte automatique et pont CUA** : Avec `autoIngest` et `cuaIngest` activés par défaut, `permissionRules/*`, `autoReview/verdict` et les métadonnées CUA structurées sont journalisés automatiquement.
3. **Export SIEM** : Utilisez `audit_log_export` ou le CLI `dsh-audit-log` pour exporter en JSONL/JSON.

## Configuration

Toutes les clés sont facultatives ; détails et codes d'erreur dans [docs/configuration.md](docs/configuration.md) :

| Clé | Défaut | Description |
| --- | --- | --- |
| `autoIngest` | `true` | Journalise automatiquement `permissionRules/decision`, `permissionRules/network` et `autoReview/verdict`. |
| `cuaIngest` | `true` | Observe en lecture seule les métadonnées structurées de `cua/operation-submit` et `user-questions/request`. |
| `maxEntries` | `10000` | Nombre maximal d'entrées conservées ; élague le préfixe le plus ancien et met à jour l'ancre. |
| `retentionDays` | `0` | Rétention en jours (`0` désactive l'élagage par ancienneté). |
| `maxEvidenceBytes` | `16384` | Taille maximale en octets du champ `evidence` par entrée. |
| `maxDetailBytes` | `65536` | Taille maximale en octets de `detail` avant calcul de `detailHash`. |
| `exportLimit` | `1000` | Nombre maximal par défaut d'entrées renvoyées par `audit_log_export`. |

## Sécurité et confidentialité

- **Zéro appel sortant** : Accède uniquement à `$DSH_HOME/audit-log/` en local, sans requête réseau ni appel modèle.
- **Pont CUA en lecture seule et Fail-Closed** : Ne s'abonne jamais à `cua/operation-prepare` et ne stocke ni saisie texte, ni presse-papiers, ni capture d'écran ; `detail` n'enregistre que `detailHash` et un fichier d'état manquant après élagage bloque avec `missing-anchor`.

## Documentation et licence

- Fiche marché en chinois : [docs/MARKET-zh.md](docs/MARKET-zh.md)
- Fiche marché en anglais : [docs/MARKET-en.md](docs/MARKET-en.md)
- Configuration : [docs/configuration.md](docs/configuration.md) · Trust Suite : [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- Scénario de captures d'écran : [docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- Licence : Apache-2.0 (voir [LICENSE](LICENSE))
