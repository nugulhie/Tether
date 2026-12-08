# 릴리스 기준 (ADR 0002, A-6)

한 버전을 고객에게 내보내려면 아래 기준을 모두 통과해야 합니다. 하나라도 빨간불이면 출고하지 않습니다.

## 1. CI (자동, PR과 main마다)
| 검사 | 워크플로 | 무엇을 막는가 |
|---|---|---|
| `test` | `test.yml` | 단위·통합 테스트 766개(`make test`) |
| `schema` | `release-gate.yml` | 실제 Postgres에서 마이그레이션 결과가 모델과 다름, 되돌리기 실패(`python -m app.schema_check`) |
| `images` | `release-gate.yml` | 샌드박스 이미지(local-agent, coding-agents)와 interceptor 이미지 빌드 실패 |
| `smoke` | `release-gate.yml` | 빌드한 이미지끼리 실제로 못 붙음: 기동, Postgres 마이그레이션, 세션 발급, 게이트웨이↔Policy API 인증, 감사 기록과 해시 체인, 지표(`make smoke`) |
| `alerts` | `release-gate.yml` | 고객에게 주는 알림 규칙(`infra/monitoring/tether-alerts.yml`)이 promtool 단위 시험을 통과하지 못함(`make alerts-test`) |

GitHub 설정에서 main의 필수 검사(required status checks)로 `test`, `schema`, `images`, `smoke`, `alerts`를 지정합니다.

## 2. 기준 서버 e2e (사람, 출고 전 한 번)
CI에는 OpenShell, GPU가 없으므로 샌드박스 격리는 기준 서버에서 확인합니다.
```bash
# 기준 서버(지금은 192.168.1.27)에 출고할 커밋을 올리고
bash infra/staging/30-control-plane.sh
python3 infra/staging/50-e2e.py      # "0 failed"여야 함
```
확인하는 것: 승인되지 않은 이미지 거부, 샌드박스 권한·파일·네트워크 제한, 정책 확대 거부, 긴급 차단, 로컬 모델 작업 실행과 결과, Claude Code·Codex의 게이트웨이 경유(회사 키가 있으면 실제 응답까지).

## 3. 깨끗한 VM 설치 (사람, 출고 전 한 번)
출고할 묶음을 만들고 서명한 뒤, 고객과 같은 순서로 처음부터 설치하고 e2e까지 돌립니다([설치 프로그램 설계](install-design.md) 7·8절).
```bash
# 빌드 서버(지금은 기준 서버)에서
bash infra/installer/build-bundle.sh X.Y.Z "$(git rev-parse --short HEAD)" ~/tether-dist
# 릴리스 키가 있는 관리자 Mac에서: 직원용 .pkg를 만들어 묶음에 넣고(MANIFEST에 추가) 서명
(cd agent-launcher && ./packaging/build-macos.sh)
bash infra/installer/sign-bundle.sh soldoc@192.168.1.27 /home/soldoc/tether-dist/tether-X.Y.Z agent-launcher/build/tether-<cli>.pkg
# VM이 있는 서버에서: "passed"로 끝나고 종료 코드 0이어야 함
bash infra/testvm/install-test.sh ~/tether-dist X.Y.Z <릴리스 키 지문>
# 회사 계정 로그인(AUTH_MODE=oidc, 시험용 IdP)으로도 한 번
TETHER_TEST_AUTH=oidc bash infra/testvm/install-test.sh ~/tether-dist X.Y.Z <릴리스 키 지문>
# 인터넷 없는 서버로도 한 번(Docker 설치 뒤 바깥 연결과 DNS를 막는다)
TETHER_TEST_OFFLINE=1 bash infra/testvm/install-test.sh ~/tether-dist X.Y.Z <릴리스 키 지문>
# 업그레이드: 직전 출고 버전 W를 설치·사용 → X.Y.Z로 업그레이드 → 백업·복구 연습 → W로 되돌리기 → 다시 업그레이드
# (X.Y.Z 묶음은 UPGRADE_FROM=W로 만든다. upgrade_from에 적는 버전마다 한 번씩)
bash infra/testvm/upgrade-test.sh ~/tether-dist W X.Y.Z <릴리스 키 지문>
# 새 서버 복구: 설치·사용·백업(키 묶음은 별도 매체) → VM을 지움 → --config-only, 설치, --data-only → 같은 서버인지 확인
bash infra/testvm/restore-test.sh ~/tether-dist X.Y.Z <릴리스 키 지문>
```

## 4. 버전과 기록
- 태그 `vX.Y.Z`. 태그 push에도 `release-gate`가 다시 돕니다.
- 릴리스 노트: DB 마이그레이션 번호, 설정 변경(새 환경변수), 이미지 digest, 고정한 에이전트 버전(Claude Code, Codex), 알려진 제한, 가드레일 규칙의 변경(새로 막는 종류).
- 가드레일 측정: `cd services/llm-gateway && python -m guardrail_eval.run`의 결과로 [가드레일 측정](guardrail-eval.md)의 결과 절을 바꿉니다. 규칙이 다루는 종류를 놓치거나, 알려진 1건 밖에서 잘못 막으면 CI의 단위 시험(`test_guardrail_eval.py`)이 실패합니다.
- 업그레이드 전 백업은 필수입니다(마이그레이션은 앞으로만 자동, 되돌리기는 백업 복구가 기본).

## 아직 기준에 없는 것 (로드맵 A-1, A-7)
- 깨끗한 VM 설치(3절)의 CI 자동화: 지금은 사람이 기준 서버에서 돌린다(KVM이 있는 자체 러너가 필요하다)
- 이미지 서명과 SBOM, 서비스 이미지의 베이스 digest 고정과 의존성 고정(지금 `services/*/Dockerfile`은 `python:3.13-slim`과 범위 지정 의존성)
- 마이그레이션이 있는 업그레이드: `upgrade-test.sh`는 있지만 지금까지 버전 사이에 마이그레이션이 없었다(0013). 마이그레이션이 추가되는 첫 버전에서 확인한다
