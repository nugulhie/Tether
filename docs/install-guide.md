# Tether 설치 안내서

고객사 서버 한 대에 Tether를 설치하는 절차입니다. 서버 관리자가 이 문서만 보고 하루 안에 끝낼 수 있게 썼습니다. 설치 프로그램이 무엇을 하는지는 [설치 프로그램 설계](install-design.md)에, 설치한 뒤의 백업·업그레이드·복구는 [운영 문서](operations.md)에 있습니다. 보안팀 심사용 자료(구조, 데이터, 키, 위협 모델, 남은 위험)는 [보안 백서](security-whitepaper.md)에 있습니다.

## 0. 받는 것
| 파일 | 내용 |
|---|---|
| `tether-<버전>.tar` | 설치 묶음(이미지, OpenShell, 설치 프로그램, 직원 Mac용 `tether` 도구). 인터넷 없이 설치됩니다 |
| `tether-<버전>.tar.sha256` | 묶음의 SHA-256 |
| `tether-<버전>.tar.sha256.sig` | 위 파일에 대한 저희 서명 |
| `release-key.pub` | 서명 확인용 공개키 |

**릴리스 키 지문**입니다. 이 문서로 받은 값과 맞춰 봅니다. 묶음과 같은 경로로 온 값은 믿지 마세요.
```
51866508be4d844c9c3ac388f66fd18dac2ba16d058c5382ae30c8ed8820cabd
```

## 1. 준비
**서버**
- Ubuntu 24.04 LTS, x86_64
- CPU 4개 이상, 메모리 8 GiB 이상, Docker 저장 위치에 빈 공간 30 GiB 이상
- 시간 동기화(NTP). 인증서와 로그인 토큰의 만료 시각이 서버 시계에 달려 있습니다.
- 고정 IP 주소. 직원 PC가 이 주소의 443 포트로 접속합니다. 443을 다른 프로그램이 쓰고 있으면 안 됩니다.

**미리 설치할 것**(설치 프로그램은 점검만 하고 직접 설치하지 않습니다)
- Docker Engine 28 이상과 `docker compose` 플러그인. 회사 미러나 Docker 공식 apt 저장소에서 설치합니다.
- 자체 모델을 쓸 경우: NVIDIA 드라이버, Container Toolkit, OpenAI 호환 추론 엔진(예: Ollama).
  - 엔진은 **127.0.0.1에만** 열고, root가 아닌 계정으로 돌립니다.
  - 바깥에 열려 있으면 설치가 멈춥니다.

**인터넷이 없는 서버(망분리)**
- 묶음 하나로 설치됩니다. 설치 중에도, 설치한 뒤에도 서버가 인터넷에 나가지 않습니다. Docker Engine만 미리 설치해 두면 됩니다(회사 미러나 오프라인 .deb).
- 로그인은 개인 인증서(`AUTH_MODE=mtls`)를 쓰거나, 서버에서 닿는 사내 IdP를 씁니다.
- 외부 모델(Anthropic, OpenAI)은 쓸 수 없습니다. 자체 모델을 씁니다.
- 작업 실행(저장소를 받아 에이전트가 고치는 기능)은 GitHub가 필요해서 쓸 수 없습니다. 아래 "이 버전의 제한"을 보세요.

**로그인 방식 정하기**
- **회사 계정(`AUTH_MODE=oidc`, 권장):** 직원이 Google Workspace, Microsoft Entra ID, Okta, Keycloak 같은 회사 IdP 계정으로 로그인합니다. 서버가 IdP에 HTTPS로 접속할 수 있어야 합니다(서명 키를 받아 옵니다).
- **개인 인증서(`AUTH_MODE=mtls`):** IdP가 없거나 서버가 인터넷에 나갈 수 없을 때 씁니다. 사람마다 인증서를 발급해 직접 전달합니다.

**회사 계정을 쓸 경우: IdP에 로그인 앱 등록**(IdP 관리자가 한 번)
- Tether 명령은 브라우저 없이 코드를 입력하는 **장치 로그인**(RFC 8628)으로 로그인합니다. 이를 지원하는 앱으로 등록합니다.
- **Google Workspace**
  1. Google Cloud 콘솔 → API 및 서비스 → OAuth 동의 화면에서 사용자 유형을 **내부**로 합니다(회사 계정만 동의할 수 있게).
  2. 사용자 인증 정보 → OAuth 클라이언트 ID 만들기 → 애플리케이션 유형 **TV 및 입력이 제한된 기기**.
  3. 클라이언트 ID와 클라이언트 보안 비밀을 3절의 `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`에 넣습니다. 이 유형의 보안 비밀은 모든 직원 PC에 배포되는 값이라 비밀로 취급하지 않습니다.
  4. `OIDC_HOSTED_DOMAINS`에 회사 도메인을 꼭 넣습니다. 넣지 않으면 설치가 거부됩니다(빠지면 회사 밖 Google 계정도 로그인할 수 있기 때문입니다).
  5. Google 토큰에는 그룹이 없으므로 관리자는 `TETHER_ADMIN_USERS`에 이메일로 적습니다.
- **그 밖의 IdP**(Entra ID, Okta, Keycloak 등): 공개 클라이언트로 등록하고 장치 코드 흐름을 켭니다. ID 토큰에 `email` claim이 들어가게 합니다. 그룹으로 관리자를 정하려면 `groups` claim도 넣습니다. issuer는 회사 테넌트 전용 주소를 씁니다(예: Entra는 `https://login.microsoftonline.com/<테넌트 ID>/v2.0`이고, `common`은 안 됩니다).

**USB 메모리 하나**
- 정책 서명 개인키를 담습니다. 이 키는 서버에 남지 않고, 정책을 바꿀 때만 꽂습니다.
- 잃어버리면 정책을 바꿀 수 없으니 사본을 금고에 둡니다.

**사무실 네트워크에서 SSH로 접속**
- 설치가 끝나면 방화벽이 SSH와 443을 사무실 대역에서만 받습니다.
- 대역 밖에서 접속한 상태면 설치 프로그램이 방화벽 적용을 거부합니다.

## 2. 묶음 확인(풀기 전에)
파일을 서버의 한 디렉터리에 옮긴 뒤 실행합니다.
```bash
openssl pkey -pubin -in release-key.pub -outform DER | sha256sum     # 0절의 지문과 같은지 확인
openssl pkeyutl -verify -pubin -inkey release-key.pub -rawin \
  -in tether-<버전>.tar.sha256 -sigfile tether-<버전>.tar.sha256.sig  # Signature Verified Successfully
sha256sum -c tether-<버전>.tar.sha256                                # tether-<버전>.tar: OK
tar -xf tether-<버전>.tar
```
- 셋 중 하나라도 다르면 **풀지 말고** 저희에게 연락하세요.
- 설치 프로그램도 시작할 때 묶음 안의 모든 파일을 다시 검증합니다.

## 3. 설정 파일 작성
고객사가 채우는 파일은 `/etc/tether/tether.conf` 하나입니다. 비밀 값은 넣지 않습니다. API 키는 파일 경로로 적습니다.
```bash
sudo install -D -m 644 tether-<버전>/install/tether.conf.example /etc/tether/tether.conf
sudo nano /etc/tether/tether.conf
```
| 항목 | 넣을 값 |
|---|---|
| `RELEASE_KEY_SHA256` | 0절의 지문. 묶음의 공개키가 이 값과 다르면 설치하지 않습니다 |
| `TETHER_ADDRESS` | 직원이 접속할 이 서버의 IP 주소 |
| `TETHER_HOSTNAME` | DNS 이름. 없으면 비웁니다 |
| `AUTH_MODE` | `oidc`(회사 계정) 또는 `mtls`(개인 인증서). 1절 참고 |
| `OIDC_ISSUER` | oidc: IdP의 issuer 주소(예: `https://accounts.google.com`) |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | oidc: 1절에서 등록한 앱의 값. 보안 비밀이 없는 IdP는 비웁니다 |
| `OIDC_HOSTED_DOMAINS` | oidc: 로그인을 허용할 Google Workspace 도메인(쉼표로 구분). Google이면 필수 |
| `OIDC_SCOPE` | oidc: 비우면 기본값. Google이면 설치 프로그램이 알아서 맞춥니다 |
| `OIDC_GROUPS_CLAIM`, `ADMIN_GROUPS` | oidc: 그룹으로 관리자를 정할 때 그룹 claim 이름(기본 `groups`)과 관리자 그룹 |
| `DEVICE_CERTIFICATES` | oidc: `on`이면 직원 Mac마다 기기 인증서도 있어야 접속됩니다(기본 `off`) |
| `TETHER_ADMIN_USERS` | 관리자(쉼표로 구분). oidc는 로그인 이메일, mtls는 인증서 이름(5절에서 이 이름으로 발급) |
| `SINGLE_ADMIN_APPROVAL` | 관리자가 한 명뿐이면 `1`(자기 작업도 승인할 수 있고, 기록에 남습니다). 아니면 `0` |
| `GITHUB_ORG` | 에이전트가 작업할 GitHub 조직 |
| `LOCAL_INFERENCE_PORT` | 자체 모델 엔진의 포트(예: Ollama `11434`). 없으면 비웁니다 |
| `ANTHROPIC_API_KEY_FILE`, `OPENAI_API_KEY_FILE` | 회사 API 키가 든 파일 경로(6절). 없으면 비웁니다 |
| `CLAUDE_AUTH` | Claude Code의 인증 방식. `key`(기본): 회사 API 키. `seat`: 직원마다 자기 Claude Team/Enterprise 좌석(6절) |
| `CODEX_AUTH` | Codex의 인증 방식. `key`(기본): 회사 API 키. `seat`: 직원마다 자기 ChatGPT 로그인(6절) |
| `CODEX_SEAT_WORKSPACES`, `CODEX_SEAT_PLANS` | `CODEX_AUTH=seat`일 때 허용할 ChatGPT 워크스페이스 id와 요금제(쉼표로 구분, 예: `business,enterprise`). 비우면 모두 허용 |
| `CONTENT_RETENTION_DAYS` | 프롬프트와 응답을 보관할 기간(기본 90일) |
| `POLICY_SIGNING_KEY_EXPORT` | USB에 만들 새 파일 경로(예: `/mnt/usb/policy-signing.key`). 이미 있는 파일이면 거부합니다 |
| `FIREWALL` | `on`(권장) |
| `ADMIN_NETWORKS` | SSH와 443을 허용할 대역(예: `10.0.0.0/24,10.0.5.0/24`). 비우면 `TETHER_ADDRESS`가 속한 대역입니다 |

## 4. 설치
USB를 꽂고 마운트한 뒤 실행합니다.
```bash
sudo ./tether-<버전>/install/tether-install /etc/tether/tether.conf
```
설치 프로그램은 10단계를 차례로 출력합니다: 검증, 사전 점검, 이미지, 비밀, 인증서, 정책 서명 키, OpenShell, 제어부, 방화벽, 자기 점검. 보통 몇 분이면 끝납니다.

**실패하면**
- 설치 프로그램이 멈추고 `[FAIL] step N: ...`와 되돌리는 방법을 출력합니다.
- 원인을 고친 뒤 같은 명령을 다시 실행합니다. 이미 끝난 단계는 같은 결과를 내고, 만들어 둔 비밀과 키는 덮어쓰지 않습니다.

**방화벽 확인**
- 9단계가 끝나면 5분 안에 **새 SSH 창을 열어** 아래 명령을 실행합니다.
  ```bash
  sudo /opt/tether/current/tether-install confirm-firewall
  ```
- 하지 않으면 방화벽이 스스로 풀립니다. 잘못된 설정 때문에 서버에 들어갈 수 없게 되는 것을 막기 위해서입니다.

**정책 서명 키**
- 설치가 끝나면 USB를 빼서 보관합니다.
- `tether-doctor`는 서버 안에서 그 키를 찾으면 실패로 봅니다.

끝에 `Tether <버전> is installed.`가 나오면 설치가 끝난 것입니다. 점검은 언제든 다시 할 수 있습니다.
```bash
sudo tether-doctor          # 실패 0이어야 합니다. 경고는 내용을 읽고 판단합니다
```

## 5. 관리자와 직원 등록
직원용 설치 파일은 서버의 `/opt/tether/current/clients/tether-<버전>-macos-arm64.pkg`에 있습니다. 묶음 서명으로 함께 검증된 파일입니다. Apple 실리콘 Mac(M1 이후)용입니다.

### 회사 계정(`AUTH_MODE=oidc`)
**모두가 쓰는 폴더 만들기**(서버에서, 한 번)
```bash
sudo tether-admin client       # /etc/tether/client/ : 서버 주소, 서버 확인용 인증서, 로그인 앱 정보, 설치 파일
```
이 폴더에는 개인 정보가 없습니다. 사내 공유 폴더나 MDM으로 모두에게 나눠 줘도 됩니다.

**직원 Mac 설정**(각자)
```bash
sudo installer -pkg tether-<버전>-macos-arm64.pkg -target /    # 더블클릭 대신 터미널로(Apple 개발자 서명이 없는 패키지)
tether setup <받은 폴더>
#  Open https://www.google.com/device and enter code ABCD-EFGH  -> 브라우저에서 회사 계정으로 승인
#  Logged in.
```
- 로그인은 자동으로 갱신됩니다. IdP가 갱신을 거절하면(계정 정지, 비밀번호 변경 등) `tether login`을 다시 합니다.
- `DEVICE_CERTIFICATES=on`이면 Mac마다 `sudo tether-admin user <기기 이름>`으로 기기 인증서를 만들어, 그 폴더의 `cert.pem`과 `key.pem`을 공통 폴더에 함께 넣어 전달합니다.

**퇴사, 노트북 분실**
- IdP에서 계정을 정지합니다. 새 로그인과 로그인 갱신이 막힙니다. 이미 받은 토큰은 만료(보통 1시간)까지 남습니다.
- 바로 끊으려면 실행 중인 세션도 끝냅니다: 관리자가 `POST /v1/admin/revoke`에 `{"user_id": "<이메일>", "reason": "..."}`를 보냅니다.

### 개인 인증서(`AUTH_MODE=mtls`)
**인증서 발급**(서버에서, 사람마다 한 번)
```bash
sudo tether-admin user <이름>          # 90일. 기간을 바꾸려면: sudo tether-admin user <이름> 180
```
- `/etc/tether/pki/ca/users/<이름>/`에 폴더가 생깁니다. 개인 인증서와 키, 서버 확인용 인증서, 접속 설정이 들어 있습니다.
- `TETHER_ADMIN_USERS`에 적은 관리자부터 발급합니다.
- 폴더는 그 사람에게 **직접** 전달합니다(USB 또는 대면). 메일이나 메신저로 보내지 마세요. 키가 곧 그 사람의 신원입니다.
- 전달한 뒤 서버의 폴더는 지워도 됩니다. 다시 필요하면 새로 발급합니다.

**직원 Mac 설정**(각자, 설치 파일은 인증서 폴더와 같이 전달합니다)
```bash
sudo installer -pkg tether-<버전>-macos-arm64.pkg -target /    # 더블클릭 대신 터미널로(Apple 개발자 서명이 없는 패키지)
tether setup <받은 폴더>                # "Logged in as <이름>"이 나오면 끝
```
- 직원에게는 [사용 안내](usage.md)의 "직원용" 부분을 보여 주세요.
- 관리자도 같은 도구로 작업을 승인합니다(`tether job list --status pending`, `tether job approve <id> --reason ...`).

**퇴사, 노트북 분실**
```bash
sudo tether-admin revoke <이름>         # 인증서 폐기. 출력에 나오는 대로 실행 중인 세션도 끝냅니다
```

## 6. 외부 모델 API 키(선택)
Claude Code와 Codex를 쓰려면 회사 API 키를 서버에 파일로 둡니다. 키는 직원 PC나 샌드박스로 전달되지 않고, 서버의 LLM 게이트웨이만 씁니다.
```bash
sudo sh -c 'umask 077; cat > /etc/tether/secrets/anthropic.key'   # 키를 붙여 넣고 Ctrl-D
```
- `tether.conf`에 `ANTHROPIC_API_KEY_FILE=/etc/tether/secrets/anthropic.key`를 채우고 `tether-install`을 다시 실행하면 적용됩니다.
- 키를 바꿀 때도 같은 방법을 씁니다.
- 키를 넣지 않은 공급자는 "not configured"로 거부됩니다.

### 직원마다 자기 Claude 좌석으로 쓰기(`CLAUDE_AUTH=seat`)
회사가 Claude Team이나 Enterprise 좌석을 직원마다 갖고 있다면, 회사 API 키 대신 각자의 좌석으로 Claude Code를 쓰게 할 수 있습니다. 요금과 사용 한도는 그 사람의 좌석으로 계산되고, Anthropic 관리 화면에서도 사람별 사용량이 보입니다. Codex와 자체 모델은 그대로 회사 키와 서버를 씁니다.
- `tether.conf`에 `CLAUDE_AUTH=seat`를 넣고 `tether-install`을 다시 실행합니다. 이때 `ANTHROPIC_API_KEY_FILE`은 비워도 됩니다.
- 직원은 처음 한 번 `claude setup-token`으로 1년짜리 좌석 토큰을 만들어 `tether claude-token`으로 등록합니다(사용 매뉴얼). 등록 전에는 `tether claude`가 거부됩니다.
- 토큰은 서버에 내용 보관과 같은 키로 암호화해 둡니다. 샌드박스 안의 Claude Code는 placeholder만 보고, 진짜 토큰은 회사 게이트웨이로 가는 요청에서만 들어갑니다. 게이트웨이는 승인, 가드레일, 내용 보관, 사용량 한도, 긴급 차단을 회사 키 방식과 똑같이 적용합니다.
- 요청마다 어느 좌석이 쓰였는지 `llm.request` 이벤트에 토큰 지문(`seat_fingerprint`)이 남습니다. 등록한 토큰의 지문은 `GET /v1/admin/claude/seat-tokens`에서 봅니다.
- **회사 계정만 쓰게 하는 것은 Anthropic 쪽에서 합니다.** Tether는 등록된 토큰이 회사 조직의 좌석인지 확인할 수 없습니다. 회사 Claude 조직의 관리 기능(도메인 캡처, SSO)으로 회사 이메일 계정이 회사 조직에만 속하게 하세요.
- 퇴사나 분실: Claude 조직에서 그 사람의 좌석을 회수하면 토큰이 막힙니다. Tether에서는 `DELETE /v1/admin/claude/seat-tokens/<사람>?reason=...`로 등록을 지우고, 진행 중인 세션은 긴급 차단으로 끊습니다.
- 계약 전에 Anthropic에 Team/Enterprise 좌석을 이 방식(사내 게이트웨이를 거친 Claude Code)으로 써도 되는지 확인하세요. 개인 플랜(Free, Pro, Max)의 토큰은 다른 제품에서 쓰는 것이 금지돼 있습니다.

### 직원마다 자기 ChatGPT 로그인으로 Codex 쓰기(`CODEX_AUTH=seat`)
회사가 ChatGPT Business나 Enterprise를 쓴다면, 회사 API 키 대신 각자의 ChatGPT 로그인으로 Codex를 쓰게 할 수 있습니다. 사용량은 그 사람의 ChatGPT 요금제로 계산됩니다. Claude와 자체 모델은 영향을 받지 않습니다.
- `tether.conf`에 `CODEX_AUTH=seat`를 넣고 `tether-install`을 다시 실행합니다. 이때 `OPENAI_API_KEY_FILE`은 비워도 됩니다.
- 회사 계정만 쓰게 하려면 `CODEX_SEAT_WORKSPACES`에 회사 ChatGPT 워크스페이스 id를, `CODEX_SEAT_PLANS`에 허용할 요금제(예: `business,enterprise`)를 넣습니다. 등록할 때와 요청마다 확인하므로, 개인 Plus 계정이나 다른 회사 워크스페이스는 거부됩니다. 워크스페이스 id는 직원이 등록한 뒤 `tether codex-login --status`나 `GET /v1/admin/codex/seats`에서 보입니다.
- 직원은 처음 한 번 `tether codex-login`을 실행해 ChatGPT로 로그인합니다(사용 매뉴얼). 직원 PC에서 쓰는 Codex 로그인과는 별개인 새 로그인이고, 등록 전에는 `tether codex`가 거부됩니다.
- **로그인은 샌드박스에 들어가지 않습니다.** Policy API가 내용 보관과 같은 키로 암호화해 두고, 만료 전에 직접 갱신합니다. 게이트웨이는 요청마다 그 사람의 액세스 토큰을 받아 ChatGPT의 Codex 서버(`chatgpt.com/backend-api/codex`)로 보냅니다. 승인, 가드레일, 내용 보관, 사용량 한도, 긴급 차단은 회사 키 방식과 같습니다.
- 요청마다 어느 로그인이 쓰였는지 `llm.request`에 지문(`seat_fingerprint`)과 워크스페이스(`seat_workspace`)가 남습니다.
- 갱신을 OpenAI가 거절하면(로그아웃, 비밀번호 변경, 워크스페이스에서 제외 등) 그 사람의 Codex 요청은 거부되고 `codex.seat.refresh` 실패가 감사에 남습니다. 직원이 `tether codex-login`을 다시 하면 됩니다.
- 퇴사나 분실: `DELETE /v1/admin/codex/seats/<사람>?reason=...`로 지우면 OpenAI에서도 그 로그인을 폐기합니다. ChatGPT 워크스페이스에서 그 사람을 빼도 다음 갱신부터 막힙니다. 진행 중인 세션은 긴급 차단으로 끊습니다.
- 서버는 `auth.openai.com`(갱신)과 `chatgpt.com`(Codex 요청)에 닿아야 합니다.
- 이 방식은 Codex가 ChatGPT 로그인으로 쓰는 공개되지 않은 경로를 씁니다. OpenAI가 경로를 바꾸면 Tether를 갱신해야 할 수 있습니다. 도입 전에 OpenAI에 이 방식(사내 게이트웨이가 로그인을 보관·갱신)으로 써도 되는지 확인하세요.

## 7. 정책 바꾸기
설치할 때 기본 정책 하나가 서명되어 들어갑니다. 허용 저장소는 `GITHUB_ORG`의 저장소이고, 인터넷은 github.com, pypi.org, npm만 열립니다. 바꾸려면 다음과 같이 합니다.
```bash
mkdir -p ~/policies && cp /opt/tether/current/policy-default.yaml ~/policies/default.yaml   # 처음 한 번
#   ~/policies/default.yaml을 고칩니다(@GITHUB_ORG@는 실제 조직 이름으로 바꿉니다)
sudo tether-admin policy publish ~/policies /mnt/usb/policy-signing.key
```
- 게시하기 전에 정책 형식을 검사합니다. 틀리면 게시하지 않습니다.
- 키는 네트워크가 없는 컨테이너 안에서만 읽고, 서버에 복사하지 않습니다.
- 끝나면 USB를 뺍니다.

## 8. 설치한 뒤
- **백업:** 매일 03:30에 자동으로 받습니다. 한 달에 한 번 복구 연습을 합니다(`sudo tether-restore --drill <백업>`). 키 묶음은 서버 밖의 다른 매체로 옮겨 두세요. 자세한 내용은 [운영 문서](operations.md) 1–2절에 있습니다.
- **업그레이드:** 새 묶음을 2절처럼 확인한 뒤 `tether-upgrade`로 합니다. [운영 문서](operations.md) 3절을 보세요.
- **서버 재부팅:** Tether와 방화벽이 저절로 다시 뜹니다. `sudo tether-doctor`로 확인합니다.
- **인증서 만료:** 직원 인증서는 90일(재발급), 서버 인증서는 약 1년, CA는 10년입니다. `tether-doctor`가 만료 30일 전부터 경고합니다. 서버 인증서는 `tether-install`을 다시 실행하면 새로 발급됩니다.

## 9. 문제 해결
| 메시지 | 원인과 조치 |
|---|---|
| `release key fingerprint ... is not RELEASE_KEY_SHA256` | 지문을 잘못 옮겼거나 묶음이 바뀌었습니다. 0절의 값과 다시 맞춰 보고, 그래도 다르면 설치하지 말고 연락하세요 |
| `Ubuntu 24.04 required`, `at least 4 CPUs`, `at least 8 GiB memory` | 1절의 서버 조건을 확인합니다 |
| `the kernel has no Landlock LSM` | Ubuntu 24.04 기본 커널을 씁니다. 직접 만든 커널이면 Landlock을 켭니다 |
| `Docker Engine is not installed`, `Docker Engine 28 or later required` | 1절의 "미리 설치할 것"을 확인합니다 |
| `TETHER_ADDRESS ... is not an address of this host` | 서버의 실제 IP를 적습니다(`ip -4 addr`로 확인) |
| `port 443 is in use` | 443을 쓰는 다른 웹 서버를 멈춥니다 |
| `the inference engine ... listens beyond 127.0.0.1` | 엔진이 127.0.0.1에만 열리게 설정합니다(Ollama: `OLLAMA_HOST=127.0.0.1`) |
| `... does not exist (mount the USB stick?)` | USB를 마운트하고 `POLICY_SIGNING_KEY_EXPORT` 경로를 확인합니다 |
| `your SSH address ... is outside ...` | 사무실 대역에서 접속하거나, `ADMIN_NETWORKS`에 지금 접속한 대역을 넣습니다 |
| `Tether ... is installed here; to move to ... use ./install/tether-upgrade` | 다른 버전이 이미 설치돼 있습니다. [운영 문서](operations.md) 3절을 보세요 |
| 설치 직후 SSH가 끊김 | 5분 뒤 방화벽이 저절로 풀립니다. 다시 접속해 `ADMIN_NETWORKS`를 고친 뒤 `tether-install`을 다시 실행합니다 |

해결되지 않으면 `sudo tether-doctor --json`의 결과와 설치 출력을 보내 주세요.

## 이 버전의 제한
- 회사 계정 로그인은 장치 로그인(RFC 8628)을 지원하는 OIDC IdP가 있어야 합니다. 출고 전 시험은 시험용 IdP로 했고, 실제 Google Workspace와 Entra ID에서의 확인은 고객사 IdP에 앱을 등록한 뒤 합니다.
- 직원용 도구는 Apple 실리콘 Mac용만 있습니다. Apple 개발자 인증서로 서명하지 않아 터미널에서 설치합니다(MDM으로 배포해도 됩니다).
- 에이전트는 `GITHUB_ORG`의 공개 저장소에서만 작업합니다. 비공개 저장소는 GitHub App을 지원한 뒤에 됩니다.
- 사내 Git 서버(GitLab, Gitea 등)는 아직 지원하지 않습니다. 그래서 인터넷이 없는 서버에서는 작업 실행을 쓸 수 없습니다. 샌드박스, 정책, 감사, 자체 모델은 인터넷 없이 동작합니다.
