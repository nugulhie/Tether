# ADR 0002: 판매용 제품 형태 — 고객사 설치형, 외부 모델 포함

- 상태: 채택 (2026-11-26)
- 관련: [ADR 0001](0001-local-llm-agent-control.md), [production-checklist](../production-checklist.md), [threat-model](../threat-model.md)

## 1. 배경

Tether는 지금 한 회사의 GPU 서버 한 대에서 시범 운영 중이다(`infra/staging/`). 이것을 다른 회사가 사서 직접 설치하고 운영하고 감사할 수 있는 제품으로 만든다.

PM, 아키텍트, 개발자, QA 관점 검토에서 세 가지가 출시를 막는 문제로 나왔다.
1. 배포 형태가 정해지지 않았다.
2. 신원과 키 관리가 수작업이다.
3. 설치, 업그레이드, 복구 경로가 없다.

이 ADR은 1을 결정하고, 2와 3의 방향을 정한다.

## 2. 결정

### P1. 고객사 서버에 설치하는 단일 고객 전용 제품이다
- 설치 하나가 고객사 하나다. 멀티테넌트와 우리가 호스팅하는 SaaS는 범위 밖이다.
- 고객사 데이터(프롬프트, 응답, 감사 기록, 키)는 고객사 밖으로 나가지 않는다. 우리는 운영 데이터에 접근하지 않는다.
- 그래서 DB 스키마에 테넌트 구분을 넣지 않는다. 한 고객사 안의 조직 구분은 그룹(IdP)과 정책으로 한다.

### P2. 모델 공급자는 자체 모델과 외부 모델 둘 다 지원한다
- 자체 모델: 고객사 GPU의 OpenAI 호환 서버(Ollama, vLLM 등). 지금의 `local` 공급자다.
- 외부 모델: Anthropic, OpenAI. llm-gateway에 이미 공급자로 있고, 회사 키는 게이트웨이만 갖는다.
- 어떤 경로든 같은 통제를 거친다: 세션 토큰, 정책의 모델 허용 목록, 가드레일, 내용 암호화 보관, 사용량 감사.
- 외부 모델은 인터넷 연결이 필요하다. 외부 모델을 쓰지 않는 고객을 위해 오프라인(air-gap) 설치도 지원한다.

### P3. 고객사마다 다른 부분은 교체 가능한 연결 지점으로 둔다
| 연결 지점 | 지금 | 제품에서 |
|---|---|---|
| 사람 신원 | 클라이언트 인증서(`AUTH_MODE=mtls`), OIDC 코드 있음 | **OIDC가 기본**(Google, Entra ID, Okta, Keycloak). 기기 인증서는 "등록된 기기인지" 확인에만 사용 |
| 그룹·퇴사 | 없음 | OIDC 그룹 claim(코드 있음) 다음으로 SCIM |
| 키 보관 | `.env`의 Fernet 키 한 개, 교체 불가 | 키 공급자 인터페이스: 파일, Vault, AWS KMS. 키 ID를 저장해 교체 가능하게 |
| 코드 저장소 | GitHub(App 토큰 브로커 코드 있음) | GitHub 먼저, GitLab은 수요 확인 뒤 |
| 클라우드 자격 | AWS STS 브로커 | 선택 기능. 없어도 제품이 동작해야 함 |
| 모델 | local, Anthropic, OpenAI | 그대로. Azure OpenAI·Bedrock은 수요 확인 뒤 |

### P4. 설치 단위는 컨테이너 묶음이고, 버전은 하나로 묶는다
- 한 번에 받는 설치 묶음(이미지, compose 또는 Helm, 설치 프로그램, 서명) 하나에 버전 번호 하나를 붙인다.
- 설치 프로그램 하나가 사전 점검, 설정 입력, 인증서 발급, 기동, 자기 점검을 한다. 지금의 `00`~`90` 스크립트를 이것으로 합친다.
- 업그레이드: 버전 사이 DB 마이그레이션은 앞으로만 가며 자동이다. 업그레이드 전에 자동으로 백업한다. 감사 해시 체인은 업그레이드를 거쳐도 이어진다.
- 첫 지원 대상: Ubuntu LTS 한 대(지금 구조) 다음으로 Kubernetes(Helm).

### P5. 보안 주장은 증거가 있는 것만 한다
- 샌드박스에는 프로그램 단위 실행 차단이 없다(OpenShell 한계). 판매 문서에는 실제로 강제되는 것만 적는다: 일반 사용자 실행, Landlock, 사이트·프로그램별 네트워크 제한, 이미지 고정.
- 가드레일은 규칙 기반이다. 평가 데이터셋으로 측정한 놓침률과 잘못 막은 비율을 릴리스마다 공개한다.
- 감사 기록의 무결성은 고객이 직접 검증할 수 있어야 한다(검증 도구와 절차 제공).

## 3. 이미 있는 것 (스테이징에서 켜지 않았을 뿐)
- OIDC 로그인과 그룹 claim(`AUTH_MODE=oidc`, `OIDC_*`)
- 외부 모델 공급자(Anthropic, OpenAI)와 회사 키 보관
- GitHub App 토큰 브로커, AWS STS 브로커(`services/credential-broker`)
- MDM 설정 생성기(`infra/mdm`), Claude Code를 게이트웨이에 고정하는 기능
- CI(`.github/workflows/test.yml`, `policy.yml`)
- 승인자와 요청자 분리(`SINGLE_ADMIN_APPROVAL`은 스테이징 예외)

## 4. 새로 만들어야 하는 것 (로드맵)

### 단계 A — 외부 고객 한 곳에 설치할 수 있게 (출시를 막는 것)
1. **설치 프로그램과 설치 묶음**: 사전 점검, 설정, 기동, 자기 점검. 깨끗한 VM에서 엔지니어 없이 하루 안에 끝나는 것이 완료 기준.
   - 2026-11-26 설계 확정: [설치 프로그램 설계](../install-design.md). 서비스 CA는 서버에서 생성하고 정책 서명 키만 분리, Ubuntu 24.04만, 서명된 오프라인 묶음.
   - 2026-11-26 첫 구현(`infra/installer/`, 설계 8절): 묶음 생성·서명, `tether-install` 10단계, `tether-doctor`, `tether-admin`. 깨끗한 Ubuntu 24.04 VM(`infra/testvm/install-test.sh`)에서 처음부터 설치 7분(설치 프로그램 42초), doctor 실패 0, e2e 32개 통과·실패 0(자체 모델 항목은 VM에 GPU가 없어 건너뜀). 2026-12-08 인터넷 없는 설치 확인(`TETHER_TEST_OFFLINE=1`, VM의 바깥 연결과 DNS 차단): OpenShell gateway가 시작할 때 ghcr.io에서 받던 supervisor 이미지가 묶음에 없던 것을 찾아 rc10에서 넣음. rc10 설치·doctor 실패 0, e2e 실패 0(인터넷이 필요한 2개는 건너뜀). 작업 실행은 GitHub가 필요해 망분리에서는 안 됨(사내 Git 지원이 남음). 2026-11-27 고객용 [설치 안내서](../install-guide.md)를 썼다. 직원용 `.pkg`(Apple 실리콘)도 묶음의 `clients/`에 넣어 같은 서명으로 검증한다(rc7).
2. **업그레이드와 백업·복구**: 자동 백업, 마이그레이션, 복구 연습 절차.
   - 2026-11-26: `tether-upgrade`(`upgrade_from` 확인, 전체 백업 뒤 설치 단계, 실패하면 되돌리기 명령 출력), `tether-backup`(매일 timer, DB·브로커 저장소·설정, 비밀은 `keys.tar.gz`로 분리, 감사 체인 머리 비교), `tether-restore`(`--drill`, 되돌리기, 새 서버 복구). [운영 문서](../operations.md). VM 시험(`infra/testvm/upgrade-test.sh`) 통과: rc5 설치·사용 → rc6 업그레이드(doctor 실패 0, e2e 실패 0) → 복구 연습 → rc5로 되돌리기(업그레이드 전 감사 이벤트 해시 그대로, doctor·e2e 실패 0) → 다시 업그레이드, 15분. 2026-12-08: 같은 시험을 rc7 → rc8로 다시 통과(rc7 설정에는 `AUTH_MODE`가 없어도 mtls로 유지). 새 서버 복구 VM 시험(`infra/testvm/restore-test.sh`) 통과: rc8 설치·사용·백업(키 묶음은 별도 매체) → VM을 지움 → `--config-only`, 설치, `--data-only` → 백업 직전 감사 이벤트 해시, 두 CA와 정책 서명 공개키가 그대로, 옛 서버가 발급한 직원 인증서로 로그인, 정책 서명 개인키 없이 재구축, doctor·e2e 실패 0, 12분. 2026-12-11: 마이그레이션이 있는 첫 업그레이드 rc11 → rc12(0013 → 0014)를 같은 시험으로 통과(B2 참고). 남은 것: 주소가 바뀐 새 서버로의 복구, 서버 밖 백업 복사 자동화.
3. **키 공급자와 키 교체**: 키 ID 저장, MultiFernet 방식 교체, 백업과 키 분리.
   - 2026-11-26: 키 묶음(`CONTENT_ENCRYPTION_KEYS`, 파일 `CONTENT_ENCRYPTION_KEYS_FILE`), 행마다 키 id(마이그레이션 0012), `python -m app.rekey`와 관리자 API. Vault·KMS 직접 연동과 백업에서 키 분리는 남음.
4. **OIDC를 기본으로**: 설치할 때 IdP 설정, 기기 인증서는 선택.
   - 2026-11-27: 설치 프로그램 `AUTH_MODE=oidc`(기본). IdP 점검(설치 전 discovery, doctor에서 Policy API 컨테이너가 서명 키에 닿는지), Google `hd` 필수(`OIDC_HOSTED_DOMAINS`), `email_verified`, 이메일이나 그룹으로 관리자 지정, `DEVICE_CERTIFICATES`(기본 off면 tls-front가 인증서를 요구하지 않음), 직원 공통 폴더(`tether-admin client`). 직원 도구는 Google 장치 로그인에 필요한 `client_secret`과 scope를 받고, IdP에는 공개 CA로 접속한다. VM 시험(`TETHER_TEST_AUTH=oidc`, 시험용 IdP): 설치·doctor 실패 0, e2e 실패 0(OIDC 검사 10개: 다른 조직·조직 없는 계정·다른 앱·미확인 이메일·만료 토큰 거부, 이메일 관리자, 인증서 없이 people 리스너 통과 등). mtls 설치도 같은 묶음(rc8)으로 다시 통과. 남은 것: 실제 Google Workspace·Entra ID에서의 로그인 확인(고객사나 우리 IdP에 앱 등록 필요).
5. **외부 모델 경로 실사용 검증**: `tether claude`/`tether codex`를 샌드박스 이미지, 게이트웨이, 가드레일까지 끝까지 확인.
   - 2026-11-26: 이미지 `infra/sandbox-images/coding-agents`(Claude Code 2.1.332, Codex 0.172.0, 실행 파일은 `/usr/local/libexec/tether`), 실서버 e2e에서 두 에이전트 모두 샌드박스 → 프록시 → 게이트웨이 도달 확인. 정책 밖 모델은 403. 회사 키를 넣은 뒤 실제 응답 확인이 남음.
   - 2026-12-14: 직원별 Claude 좌석(`CLAUDE_AUTH=seat`, 선택). 직원이 `claude setup-token`의 1년 토큰을 `tether claude-token`으로 등록하면 Policy API가 내용 키로 암호화해 두고(마이그레이션 0015, 키 교체 포함), 오케스트레이터가 OpenShell 자격 증명으로 넘깁니다. 샌드박스의 Claude Code는 placeholder만 보고, 좌석 토큰은 `Authorization`, 세션 토큰은 `X-Tether-Session`에서만 게이트웨이로 갈 때 치환됩니다. 게이트웨이는 `Authorization`과 OAuth `anthropic-beta`를 그대로 넘기고(Claude Code 게이트웨이 프로토콜), 요청마다 좌석 지문을 `llm.request`에 남깁니다. 승인·가드레일·내용 보관·한도·긴급 차단은 같습니다. 깨끗한 VM(`TETHER_TEST_CLAUDE_AUTH=seat`)에서 실제 OpenShell과 Claude Code로 확인: 샌드박스에는 placeholder만 보이고, 게이트웨이가 보낸 좌석의 지문이 등록한 토큰과 같고, 지어낸 토큰을 Anthropic이 직접 401로 거절. 회사 키 모드 설치와 rc13 → 시험 묶음 업그레이드(되돌리기 포함)도 실패 0. 남은 것: 실제 Team/Enterprise 좌석으로의 응답 확인, 회사 조직 소속 확인(Tether는 못 함, 보안 백서 R8), Anthropic의 약관 확인.
   - 2026-12-15: 직원별 ChatGPT 로그인으로 Codex(`CODEX_AUTH=seat`, 선택). 리프레시 토큰이 갱신마다 바뀌어서 Claude 좌석처럼 placeholder로 넣지 않고, Policy API가 로그인을 보관하고 혼자 갱신한다(마이그레이션 0016, 행 잠금, 키 교체 포함). 샌드박스는 회사 키 방식과 같고, 게이트웨이가 세션 확인 뒤 그 사람의 액세스 토큰과 `chatgpt-account-id`를 붙여 `chatgpt.com/backend-api/codex`로 보낸다(Codex가 ChatGPT 로그인으로 쓰는 경로. 갱신 요청은 Codex 소스와 같음). 직원은 `tether codex-login`(임시 Codex 홈에서 로그인, 등록 즉시 갱신해 PC의 사본은 무효). 워크스페이스·요금제 제한(`CODEX_SEAT_WORKSPACES`, `CODEX_SEAT_PLANS`)은 Claude 좌석에서 못 하던 회사 계정 강제를 대신한다. 사전 확인: 개인 Plus 로그인으로 Codex의 API 키 방식 요청에 게이트웨이 자리에서 로그인을 바꿔 끼워 OpenAI가 200으로 응답함. 남은 것: Business/Enterprise 워크스페이스로 확인, OpenAI의 이용 조건 확인(보안 백서 R9).
6. **CI 릴리스 게이트**: 단위 테스트, 깨끗한 VM 설치, e2e가 모두 통과해야 출고.
   - 2026-11-26: `release-gate.yml`(Postgres 스키마 검사, 이미지 빌드, compose smoke)과 [릴리스 기준](../release.md). 첫 실행에서 모델과 마이그레이션의 NOT NULL 불일치 19곳을 찾아 0013으로 맞춤. 깨끗한 VM 설치 검사는 A-1 뒤.
7. **서명**: macOS 런처 Developer ID 서명·공증, 컨테이너 이미지와 설치 묶음 서명.
   - 2026-12-14 공급망([릴리스 기준](../release.md) 5절): 서비스 이미지 5개의 베이스를 digest로 고정하고 의존성은 해시를 확인하는 lock(`services/*/requirements.lock`, `make lock`, 휠만)에서만 설치, 처음 lock은 rc13에 실제로 들어간 버전과 똑같게 만들었다. CI `locks`가 `pyproject.toml`과 어긋난 lock을 막는다. 새로 들어오는 패키지는 2주 지난 릴리스만. 외부 이미지 5개(postgres, envoy, registry, OpenShell 둘)는 rc13의 digest로 받는다. 묶음에 이미지마다 SBOM(SPDX 2.3, 저장한 이미지 파일을 네트워크 없이 syft로)을 넣어 MANIFEST와 함께 서명한다. 이미지 서명은 오프라인 묶음이라 MANIFEST 서명으로 대신한다. compose smoke 15개 통과, 이 방식으로 만든 시험 묶음이 깨끗한 VM 설치(설치·doctor·e2e·감시·관리 화면 실패 0)와 rc13에서의 업그레이드 시험(업그레이드 뒤 관리 화면, 복구 연습, rc13으로 되돌리기, 다시 업그레이드)을 통과. 남은 것: macOS `.pkg`의 Developer ID 서명·공증(Apple Developer 계정 필요), coding-agents 이미지의 npm 하위 의존성과 apt 패키지 고정.

### 단계 B — 고객 보안팀 심사를 통과하게
1. 최소한의 웹 관리 화면: 승인, 감사 조회, 긴급 차단, 정책 상태.
   - 2026-12-11: Policy API가 `/admin/`에서 화면 파일 세 개(바닐라 JS, 빌드 단계 없음)를 내보내고, tls-front의 직원용 문(서버 주소의 443, 컨테이너 안 9443)이 `/admin`과 `/`를 그쪽으로 보낸다. 로그인은 OIDC면 Policy API가 대신 진행하는 device flow(`POST /v1/auth/device/start`, `/token`; 받은 ID 토큰은 다른 API와 같은 검사), 인증서면 브라우저의 개인 인증서(`tether-admin browser <이름>`이 `.p12`를 만든다). 새 조회 API: `/v1/auth/config`, `/v1/auth/whoami`, `/v1/admin/overview`, `/v1/admin/sessions`, `/v1/admin/audit/events`(최근 순, 종류·사람, 페이지). 승인·차단·긴급 해제는 원래 있던 API를 그대로 쓴다(차단은 오케스트레이터 `/v1/admin/revoke`). 이유를 받고 감사에 남긴다. 화면은 카탈로그 페이지와 같은 디자인(색, 글꼴, 로고, 카탈로그가 보여 주는 작업 승인 창의 사이드바·아바타·상태 표시)이고, 글꼴(OFL)도 서버가 직접 내보내 밖에서 아무것도 받지 않는다. 엄격한 CSP, 모든 값은 `textContent`. 테스트 21개, smoke 2개, 브라우저로 로그인·승인·감사 조회·사용량·차단 실패 안내 확인. 깨끗한 VM(rc13): 설치·doctor·e2e·감시·관리 화면 확인 실패 0(서버 주소 443으로: 리디렉트, CSP, 글꼴, 다른 파일 거부, `browser.p12`에서 꺼낸 관리자 인증서로 로그인, 관리 화면 API, 감사 체인, 앞단 → 오케스트레이터 긴급 차단과 그 감사 기록), 업그레이드 시험 rc12 → rc13 통과(업그레이드 뒤 관리 화면 확인 포함, 되돌리기 뒤 감사 해시 같음, 다시 업그레이드). 이 확인이 업그레이드의 결함을 찾았다: 묶음에서 붙이는 파일(`envoy-front.yaml`, `profiles/`)은 컨테이너를 만들 때 붙는데, 설정 글자가 같으면 compose가 컨테이너를 다시 만들지 않아 업그레이드 뒤에도 이전 버전의 경로와 샌드박스 프로필을 썼다. 이제 업그레이드는 컨테이너를 모두 새로 만든다. 2026-12-14: OIDC 설치(`TETHER_TEST_AUTH=oidc`, 시험용 IdP)로도 rc13 통과: 설치·doctor·e2e·감시 실패 0, 관리 화면 확인 26개 실패 0(앞단을 거친 장치 로그인 시작·완료, 관리자가 아닌 사람은 개요 403, 이메일로 지정한 관리자 로그인, 긴급 차단과 감사 기록). 남은 것: 실제 Google 계정으로 장치 로그인, 실제 브라우저에서 `.p12` 가져오기는 macOS 키체인까지만 확인, 정책 편집(지금은 상태만), 여러 관리자의 역할 구분.
2. 사람별 일일 사용량 한도, GPU 대기열과 동시 실행 수 제한.
   - 2026-12-11: 정책 `llm.daily_limits`(사람별 하루 요청 수·토큰, 전체와 공급자별)와 `llm.max_concurrent_requests`(한 사람이 동시에 진행하는 요청). 게이트웨이가 모델에 보내기 전에 Policy API에서 요청을 예약하고(`POST /v1/llm/usage/reserve`, 한도면 429와 자정까지의 `retry-after`, 예약 불가면 거부), 토큰은 끝난 요청의 `llm.request`에서 더한다(마이그레이션 0014 `llm_usage_daily`, 날짜는 `USAGE_TIMEZONE`). 자체 모델은 FIFO 대기열(`LOCAL_MAX_CONCURRENT` 기본 8, `LOCAL_QUEUE_MAX` 64, `LOCAL_QUEUE_TIMEOUT_SECONDS` 120, 넘치면 429). 거부는 `llm.denied`의 `data.limit`과 지표 `tether_llm_limit_refusals_total`, 알림 `TetherGpuQueueRefusing`. 사용량은 한도가 없어도 세고 `tether-admin usage`로 본다. 실제 Postgres에서 동시 예약 120건 중 한도 25건만 통과(처음엔 그날 첫 행이 없을 때 1건 초과 → 사람·날짜 advisory lock으로 고침), 스키마 검사·되돌리기, compose smoke 13개 통과. 지표 집계가 dict가 아닌 `usage`에서 예외를 내 감사 이벤트가 저장되지 않던 버그도 고침. 깨끗한 VM(rc12): 설치·doctor·e2e·감시 실패 0(5분), 업그레이드 시험 rc11 → rc12 통과(처음으로 마이그레이션이 있는 업그레이드: 0013 → 0014, 업그레이드 뒤 doctor·e2e 실패 0, 복구 연습, rc11로 되돌리기 뒤 0013, 다시 업그레이드, 15분), 설치된 VM에서 `tether-admin usage`와 대기열 설정 확인. 남은 것: VM e2e에는 회사 키와 GPU가 없어 실제 모델 요청이 한도·대기열을 지나는 경로는 단위 시험과 smoke로만 확인, 실제 GPU에서 대기열 동작 확인, 사람별이 아닌 팀(그룹)별 한도.
3. 가드레일 평가 데이터셋과 측정 결과.
   - 2026-12-08: 사례 105개(잡아야 하는 것, 적용 범위 밖, 회피 수법, 막으면 안 되는 것), 요청 전체와 스트리밍 응답 둘 다 측정, 키는 측정 때 생성. 첫 측정에서 회피 0/16·범위 밖 0/10·오탐 2건 → 정규화(NFKC, 보이지 않는 문자), 구분자, 카드 14자리 이상, 새 비밀 규칙 5개로 규칙이 다루는 46/46, 오탐 1/38(주민번호와 같은 모양의 주문번호), 회피 8/16. [가드레일 측정](../guardrail-eval.md)에 공개, 단위 시험이 출고 기준. 남은 것: 사례 수 늘리기(규칙마다 1~5개), 모델 기반 가드레일 검토.
4. 감사 기록 무결성 검증 도구.
   - 2026-12-08: `tether-admin audit export`(해시 체인을 JSON lines로)와 `tether-audit-verify`(표준 라이브러리만, Tether 코드를 쓰지 않는 독립 검증, 묶음 `install/`에 포함). 바뀐·지운·순서가 바뀐 이벤트는 체인으로, 새 해시로 다시 쓴 체인과 끝을 잘라 낸 체인은 서버 밖 기준점(백업의 체인 머리)으로 찾는다. 해시 규칙은 [운영 문서](../operations.md) 7절에 공개. `tether-restore`가 복구를 `.restores`에 남기고 `--backups`는 복구로 대체된 기록의 백업을 기준점에서 뺀다. 단위 시험 8개(서버와 같은 해시, 변경·삭제·끝 자름·재계산 탐지, 복구 뒤 기준점, CLI). 설치된 VM(rc10, 이벤트 122개)에서 서버 안·밖 검증 통과, 바꾼 이벤트·끝 자름·재계산을 각각 실패로 잡음. rc11 VM에서 서버 밖 기준점 검증 통과(B5 참고).
5. 감시 지표와 알림(Prometheus 형식), SIEM 연동 안내.
   - 2026-12-08: Policy API `/v1/metrics`(Prometheus, `METRICS_TOKEN`): 감사 이벤트·모델 요청·토큰·응답 시간·가드레일 차단·응답 저장 실패 횟수, 세션·작업·긴급 해제·보존 명령·감사 체인 상태, 그리고 `tether-doctor --prometheus`(5분 타이머)로 서버 점검 전부. 알림 규칙 13개(`infra/monitoring/tether-alerts.yml`, promtool 단위 시험이 CI `alerts`). `tether-admin metrics`가 수집 설정·토큰·CA를 한 폴더로 만들고, 인증서가 필요한 설치에는 사람으로 로그인할 수 없는 `svc-monitoring` 인증서를 준다. SIEM: 조회 API 이벤트마다 해시(`tether_chain`), 한 시간마다 검증한 체인 머리를 로그로(`tether_audit_anchor`), `tether-audit-verify --siem`이 둘 다 기준점으로 읽는다(내보낸 뒤 것·복구로 대체된 것은 뺀다). 연동 안내는 [운영 문서](../operations.md) 8절. 깨끗한 VM 설치(rc11, `install-test.sh`의 새 단계 `monitoring-check.sh`): 서버 점검 36개 지표, 프런트를 거친 지표 수집, 토큰 없는 요청 거부, `svc-monitoring` 로그인 거부, 로그의 체인 머리, SIEM 기준점으로 내보낸 기록 검증 통과. 끝의 이벤트 3개를 지우자 체인만으로는 통과했지만 SIEM 기준점으로는 "cut off the end"로 실패했다. 남은 것: 모델 게이트웨이 자체의 지표(Policy API에 닿지 못한 요청).
6. 외부 모의해킹, 보안 백서, 위협 모델 공개판.
   - 2026-12-14: [보안 백서](../security-whitepaper.md)(고객 보안팀용, 위협 모델 공개판 포함): 구성과 신뢰 경계, 포트와 방화벽, 저장하는 데이터와 보호, 밖으로 나가는 연결, 로그인과 권한, 긴급 차단, 샌드박스·네트워크 통제, 가드레일과 측정값, 감사 무결성, 키와 알고리즘, 공급망, 위협 18개와 남은 위험 7개, 고객이 맡는 것, 확인한 방법. 개발용 [위협 모델](../threat-model.md)은 그대로 둔다. 남은 것: 외부 모의해킹(업체 선정), 취약점 신고 연락처와 패치 공지(C-2).

### 단계 C — 판매 운영
1. 라이선스 키와 사용자 수 측정.
2. 지원 체계, 버전 지원 기간, 보안 패치 공지 절차.
3. ISMS-P(국내) 또는 SOC 2(해외) 대응 자료.
4. OpenShell 의존성 확인: 라이선스, 유지보수 상태, 대체 계획.
   - 2026-12-14: [OpenShell 의존성 확인](../openshell-dependency.md). Apache-2.0, CNCF 프로젝트(유지관리자 NVIDIA 11·Red Hat 3), 매주 릴리스, 공개 보안 권고 3건은 모두 0.1.8 이하에서 고쳐져 우리 0.1.9는 해당 없음, 기본으로 켜진 원격 측정은 설치 프로그램이 끔. 계속 쓴다. 할 일: 묶음에 라이선스 고지(재배포 조건, 지금 없음), 0.1.12로 업그레이드(0.1.11 드라이버 배치 변경), doctor의 원격 측정 확인, 출고마다 보안 권고 확인. 빠져나갈 길: 고정 버전으로 운영 → 샌드박스 실행층 교체(OpenShell을 아는 곳은 오케스트레이터의 CLI 호출, interceptor, 컴파일러 출력부, 프로필).

## 5. 트레이드오프
- 설치형이라 고객사마다 환경이 다르다. 지원 비용을 줄이려면 지원하는 OS·GPU·IdP 조합을 좁게 시작한다.
- 멀티테넌트를 하지 않으므로 SaaS로 갈 때는 다시 설계해야 한다. 지금은 고객 데이터를 고객사 밖에 두지 않는다는 점이 판매 논리이므로 받아들인다.
- 외부 모델을 포함하면 인터넷 연결 설치와 오프라인 설치 두 가지를 테스트해야 한다.

## 6. 열린 질문
- 첫 고객의 IdP, Mac·Windows·Linux 비율, GPU 보유 여부.
- 가격 단위: 사용자 수, 서버 수, 사용량.
- Windows 런처 필요 여부.
