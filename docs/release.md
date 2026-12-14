# 릴리스 기준 (ADR 0002, A-6)

한 버전을 고객에게 내보내려면 아래 기준을 모두 통과해야 합니다. 하나라도 빨간불이면 출고하지 않습니다.

## 1. CI (자동, PR과 main마다)
| 검사 | 워크플로 | 무엇을 막는가 |
|---|---|---|
| `test` | `test.yml` | 단위·통합 테스트 828개(`make test`) |
| `schema` | `release-gate.yml` | 실제 Postgres에서 마이그레이션 결과가 모델과 다름, 되돌리기 실패(`python -m app.schema_check`) |
| `images` | `release-gate.yml` | 샌드박스 이미지(local-agent, coding-agents)와 interceptor 이미지 빌드 실패 |
| `smoke` | `release-gate.yml` | 빌드한 이미지끼리 실제로 못 붙음: 기동, Postgres 마이그레이션, 세션 발급, 게이트웨이↔Policy API 인증, 감사 기록과 해시 체인, 지표(`make smoke`) |
| `alerts` | `release-gate.yml` | 고객에게 주는 알림 규칙(`infra/monitoring/tether-alerts.yml`)이 promtool 단위 시험을 통과하지 못함(`make alerts-test`) |
| `locks` | `release-gate.yml` | 서비스의 `pyproject.toml` 의존성이 바뀌었는데 `requirements.lock`이 그대로(5절, `make lock`) |

GitHub 설정에서 main의 필수 검사(required status checks)로 `test`, `schema`, `images`, `smoke`, `alerts`, `locks`를 지정합니다.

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
- OpenShell 보안 권고(https://github.com/ai-openshell/openshell/security/advisories)를 확인하고, 묶음의 버전이 해당하면 그 출고에서 올립니다([OpenShell 의존성](openshell-dependency.md)).
- 업그레이드 전 백업은 필수입니다(마이그레이션은 앞으로만 자동, 되돌리기는 백업 복구가 기본).

## 5. 공급망 (로드맵 A-7)
- **서비스 이미지**: 베이스는 digest로 고정(`ARG BASE=python:3.13.18-slim-trixie@sha256:…`), 의존성은 `services/<서비스>/requirements.lock`에서만 받는다(`pip install --require-hashes --only-binary=:all:`, 해시가 다르거나 lock에 없는 패키지는 설치 실패, 소스 빌드 없음). 우리 코드는 소스로 복사하므로 lock 밖에서 받는 것이 없다.
- **lock 갱신**: `pyproject.toml`의 의존성을 바꾸면 `make lock`(`infra/deps/lock.sh`)을 돌려 lock도 함께 커밋한다. 이미 lock에 있는 버전은 그대로 두고, 새로 들어오는 패키지는 2주 이상 지난 릴리스만 고른다(갓 올라온 탈취 릴리스를 피하려고). 전체를 올리려면 `--upgrade`. CI의 `locks`가 lock과 `pyproject.toml`이 어긋나면 실패한다.
- **외부 이미지**(postgres, envoy, registry, OpenShell 두 개): `build-bundle.sh`가 시험을 통과한 digest로 받아 태그를 붙인다. 위쪽 태그가 옮겨져도 묶음 내용은 바뀌지 않는다. 바꿀 때는 새 태그를 시험한 뒤 그 digest를 적는다.
- **SBOM**: 묶음의 `sbom/<이미지>.spdx.json`(SPDX 2.3). 저장한 이미지 파일 자체를 네트워크 없이 syft(digest 고정)로 읽어, 고객이 실제로 불러오는 OS 패키지·Python·npm 패키지·실행 파일을 적는다. MANIFEST.json에 해시가 들어가 함께 서명된다.
- **이미지 서명**: 이미지 파일은 MANIFEST.json의 해시와 그 서명(릴리스 키)으로 검증된다(`tether-install` 1·3단계). 레지스트리를 거치지 않는 오프라인 묶음이라 cosign 같은 레지스트리 서명은 쓰지 않는다.

## 아직 기준에 없는 것 (로드맵 A-1, A-7)
- 깨끗한 VM 설치(3절)의 CI 자동화: 지금은 사람이 기준 서버에서 돌린다(KVM이 있는 자체 러너가 필요하다)
- 샌드박스 이미지 `sandbox-coding-agents`: 베이스와 Claude Code·Codex 버전은 고정이지만, 그 npm 패키지의 하위 의존성과 `apt-get`으로 받는 패키지(git, ripgrep)는 빌드할 때의 최신이다(SBOM에는 실제로 들어간 버전이 남는다). 서비스 이미지의 `apt` 패키지도 베이스 이미지에 든 것만 쓰지만 베이스 갱신은 사람이 한다
- macOS 직원용 `.pkg`의 Developer ID 서명과 공증(지금은 ad-hoc 서명, Apple Developer 계정 필요)
