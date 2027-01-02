# dsh-audit-log

[简体中文](README.md) | [English](README-en.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md) | **한국어** | [हिन्दी](README-hi.md) | [Español](README-es.md) | [Português](README-pt.md) | [Français](README-fr.md) | [Deutsch](README-de.md) | [Русский](README-ru.md)

**DeepSeek Harness(DSH 0.3/0.4.x)**용 로컬 해시 체인 감사 로그 플러그인으로, PerryLink **Trust Suite**의 감사 무결성 및 보존 권한을 담당합니다. 변조 방지 추가, 전체 체인 검증, 접두사 보존 정리, 읽기 전용 CUA 작업/승인 증거 브리지, SIEM 친화적 JSONL/JSON 내보내기를 제공합니다(Host 전용, 런타임 의존성 없음).

## 설치

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **호환성**: DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0`(`0.4.1-alpha.1` 기본 PTC 모드 호환), Node.js `^24.22.3 || >=26.13.1`.
- **Trust Suite 연동**: `dsh-permission-rules`, `dsh-auto-review`, `dsh-review-inbox`, `dsh-review-lenses`와 호스트 이벤트 계약으로 독립 연동합니다([docs/TRUST-SUITE.md](docs/TRUST-SUITE.md) 참조).

## 도구 및 인터페이스

독립 Web UI가 없는 Host 전용 도구/CLI 플러그인으로 4개 모델 도구, 1개 Host 서비스, 1개 CLI를 제공합니다.

| 도구 / 인터페이스 | 유형 | 설명 |
| --- | --- | --- |
| `audit_log_append` | 모델 도구 | 해시 체인이 적용된 감사 이벤트 추가(호출자 타임스탬프 역기입 금지). |
| `audit_log_verify` | 모델 도구 | 해시 체인, 시퀀스 연속성, 보존 `anchor` 및 `head` 일관성 검증. |
| `audit_log_export` | 모델 도구 | SIEM 친화적 JSONL / JSON 감사 레코드 내보내기. |
| `audit_log_tail` | 모델 도구 | 최신 감사 로그 항목 조회. |
| `ctx.auditLog` | Host 서비스 | 다른 플러그인을 위한 내부 기록·검증·`prune()` API. |
| `dsh-audit-log` | CLI | 명령줄 조회·검증·내보내기 진입점(`./bin/dsh-audit-log.mjs`). |

## 주요 사용 흐름

1. **무결성 점검**: `audit_log_verify`로 전체 해시 체인과 앵커를 검증하고 `audit_log_tail`로 최근 이벤트를 확인합니다.
2. **자동 수집 및 읽기 전용 브리지**: 기본 활성화된 `autoIngest` / `cuaIngest`로 `permissionRules/*`, `autoReview/verdict` 및 CUA 작업/승인 메타데이터를 자동 기록합니다.
3. **SIEM 아카이브**: `audit_log_export` 또는 `dsh-audit-log` CLI로 JSONL/JSON 로그를 내보냅니다.

## 설정

모든 설정 키는 선택 사항입니다. 자세한 파라미터와 오류 코드는 [docs/configuration.md](docs/configuration.md)를 참조하세요.

| 키 | 기본값 | 설명 |
| --- | --- | --- |
| `autoIngest` | `true` | `permissionRules/decision`, `permissionRules/network`, `autoReview/verdict` 자동 기록. |
| `cuaIngest` | `true` | `cua/operation-submit` 및 `user-questions/request` 구조화 메타데이터를 읽기 전용으로 관찰. |
| `maxEntries` | `10000` | 최대 보존 항목 수(초과 시 가장 오래된 연속 접두사 정리 및 앵커 갱신). |
| `retentionDays` | `0` | 일수 기준 보존 임계값(`0`이면 기간 정리 비활성화). |
| `maxEvidenceBytes` | `16384` | 단일 항목 `evidence` 필드의 최대 바이트 크기. |
| `maxDetailBytes` | `65536` | `detailHash` 계산 전 `detail` 최대 바이트 크기. |
| `exportLimit` | `1000` | `audit_log_export` 호출당 기본 최대 내보내기 항목 수. |

## 보안 및 개인정보

- **외부 통신 없음**: `$DSH_HOME/audit-log/`만 로컬에서 읽고 쓰며 네트워크 요청이나 모델 호출을 수행하지 않습니다.
- **읽기 전용 CUA 경계 및 Fail-Closed 보호**: `cua/operation-prepare`를 구독하지 않으며 입력 본문·클립보드·스크린샷을 저장하지 않습니다. `detail`은 `detailHash`만 보관하며, 정리된 로그의 상태 파일이 누락되면 `missing-anchor`를 반환하고 쓰기를 거부합니다.

## 문서 및 라이선스

- 중국어 마켓 안내: [docs/MARKET-zh.md](docs/MARKET-zh.md)
- 영어 마켓 안내: [docs/MARKET-en.md](docs/MARKET-en.md)
- 설정 안내: [docs/configuration.md](docs/configuration.md) · Trust Suite: [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- 스크린샷 계획: [docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- 라이선스: Apache-2.0 ([LICENSE](LICENSE) 참조)
