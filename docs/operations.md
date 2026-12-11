# 운영: 백업, 복구, 업그레이드 (ADR 0002, A-2)

설치 프로그램(`tether-install`)으로 설치한 서버의 운영 절차입니다. 명령은 모두 서버에서 root(`sudo`)로 실행합니다. 설치 자체는 [설치 프로그램 설계](install-design.md)를 보세요.

## 1. 백업 `tether-backup`
설치하면 매일 03:30(최대 15분 지연)에 `tether-backup.timer`가 백업합니다. 서버가 꺼져 있어 놓친 백업은 켜진 뒤에 실행됩니다. 직접 실행할 수도 있습니다.
```bash
sudo tether-backup                          # 지금 백업
sudo tether-backup --label before-change    # 이름 붙인 백업: 자동으로 지우지 않음
sudo tether-backup --keys-out /mnt/usb      # 키 묶음은 USB 등 다른 매체에 쓰기
```
백업 하나는 `/var/lib/tether/backups/<UTC 시각>-<버전>[-<이름>]/` 디렉터리 하나입니다(root만 읽기).
| 파일 | 내용 |
|---|---|
| `db.dump` | Postgres 전체(`pg_dump -Fc`): 정책, 세션, 작업, 감사 기록, 암호화된 프롬프트·응답 |
| `broker.db` | 자격 증명 브로커 저장소(SQLite 온라인 백업). 안의 비밀은 암호화되어 있음 |
| `config.tar.gz` | `/etc/tether`와 OpenShell CLI 설정 중 비밀이 아닌 것: 설정, 인증서, 정책 공개키, 디렉터리 권한 |
| `keys.tar.gz` | 비밀 전부: `secrets.env`, `compose.env`, 두 CA의 개인키, 서버 개인키, OpenShell 게이트웨이 키와 상태 |
| `backup.json` | 버전, 마이그레이션 번호, 감사 체인 머리, 각 파일의 SHA-256 |

- **키와 데이터는 따로 보관합니다.** `db.dump`만으로는 내용을 읽을 수 없고 `keys.tar.gz`가 있어야 합니다. 서버 밖으로 복사할 때 두 가지를 다른 매체나 금고에 둡니다.
- **이름 없는 백업은 최근 14개만 남깁니다**(`--keep N`). 이름 붙은 백업(`pre-upgrade-…`, `pre-restore`)은 직접 지울 때까지 남습니다.
- **감사 기록 변조를 확인합니다.** 백업할 때마다 감사 해시 체인을 검증합니다. 또 지난 백업(또는 복구) 때 기록한 체인 머리가 지금도 같은 해시인지 봅니다. 다르면 백업은 남기되 종료 코드 3과 `ALERT`를 냅니다. 체인 전체를 다시 계산해 바꾼 경우는 서버 안에서는 알 수 없으므로, `backup.json`의 `audit.head_hash`를 서버 밖에 남겨 두세요.
- **정책 서명 개인키는 백업에 없습니다.** 처음부터 서버에 없기 때문입니다. 설치할 때 내보낸 USB를 따로 보관합니다.

## 2. 복구 연습 `tether-restore --drill`
한 달에 한 번 합니다. `tether-doctor`는 35일이 지나면 경고합니다. 설치에는 아무것도 바꾸지 않습니다.
```bash
sudo tether-restore --drill /var/lib/tether/backups/<백업>
sudo tether-restore --drill <백업> --keys /mnt/usb/<백업>-keys.tar.gz   # 키를 따로 둔 경우
```
확인하는 것:
- 각 파일이 `backup.json`의 해시와 같은지
- DB를 임시 DB에 복원했을 때 마이그레이션 번호가 맞는지
- 감사 체인이 검증되고 그 머리가 `backup.json`과 같은지
- **백업의 키로** 저장된 모든 내용이 열리는지
- 브로커 저장소의 무결성
- 키 묶음에 두 CA가 있는지

임시 DB는 끝나면 지웁니다.

## 3. 업그레이드 `tether-upgrade`
새 버전 묶음을 받으면 먼저 풀기 전에 서명을 확인합니다([설치 안내서](install-guide.md) 2절). 그다음 **새 묶음의** `tether-upgrade`를 실행합니다.
```bash
sudo ./tether-<새 버전>/install/tether-upgrade /etc/tether/tether.conf
```
1. 묶음을 검증합니다. 새 묶음의 `MANIFEST.json` `upgrade_from`에 지금 버전이 없으면 거부합니다. 버전은 건너뛰지 않고 낮추지도 않습니다.
2. 전체 백업을 받습니다(`<시각>-<지금 버전>-pre-upgrade-to-<새 버전>`). 실패하면 아무것도 바꾸지 않고 멈춥니다.
3. 설치 단계를 그대로 실행합니다: 이미지, 인증서, DB 마이그레이션(앞으로만), 재기동(컨테이너를 모두 새로 만듭니다. tls-front 경로 설정과 샌드박스 프로필처럼 묶음에서 붙이는 파일은 컨테이너를 만들 때 붙기 때문입니다), 방화벽.
4. `tether-doctor`를 실행합니다.

백업 뒤 어느 단계에서든 실패하면 되돌리는 명령을 출력합니다(4절). 백업과 되돌리기 사이에 쓰인 데이터(새 감사 기록, 작업)는 되돌리면 사라집니다. 그러니 업무 시간 밖에 하세요. 업그레이드해도 감사 해시 체인은 이어집니다. 마이그레이션은 행을 지우거나 다시 쓰지 않습니다.

이전 버전의 파일(`/opt/tether/<버전>`)과 이미지는 지우지 않습니다. 되돌리기에 필요하기 때문입니다.

## 4. 되돌리기와 복구 `tether-restore`
**같은 서버를 백업 시점으로**(업그레이드 실패 후 되돌리기 포함):
```bash
sudo tether-restore /var/lib/tether/backups/<백업>
```
1. 지금 상태를 먼저 `pre-restore` 백업으로 남깁니다(`--no-safety-backup`으로 생략).
2. Tether를 멈춥니다.
3. 설정, 키, OpenShell 게이트웨이 상태를 백업 것으로 바꿉니다. 바뀌기 전 파일은 `/var/lib/tether/restore-<시각>/`에 남습니다.
4. 백업을 받았던 버전(`/opt/tether/<버전>`)으로 전환합니다.
5. DB와 브로커 저장소를 복원합니다.
6. 기동하고 `tether-doctor`를 실행합니다.

**새 서버로(서버를 잃은 경우)**:
```bash
sudo ./install/tether-restore --config-only <백업>     # 1. 설정과 키(설치 전). 주소가 바뀌었으면 /etc/tether/tether.conf 수정
sudo ./install/tether-install /etc/tether/tether.conf  # 2. 백업과 같은 버전의 묶음. 키는 그대로 쓰고, 주소가 바뀌었으면 서버 인증서만 새로 발급
sudo tether-restore --data-only <백업>                 # 3. DB와 브로커 저장소
```
- 사용자 인증서는 그대로 씁니다. 사용자 CA가 백업에 있기 때문입니다.
- OpenShell 버전이 백업과 다르면 경고합니다. 그 버전 묶음의 `.deb`로 맞춥니다.

## 5. 점검
`tether-doctor`의 `backup` 항목은 다음을 봅니다.
- 마지막 백업이 2일 안인지
- `tether-backup.timer`가 켜져 있는지
- 35일 안에 복구 연습을 했는지

## 6. 출고 전 시험
`infra/testvm/upgrade-test.sh`는 깨끗한 VM에서 다음을 한 번에 시험합니다([릴리스 기준](release.md) 3절).
1. 이전 버전을 설치하고 사용합니다.
2. 새 버전 `tether-install`이 이전 버전을 덮어쓰지 못하는지 확인합니다.
3. 업그레이드한 뒤 doctor와 e2e를 돌립니다. 새 버전에 웹 관리 화면이 있으면 관리 화면 확인(`console-check.sh`)도 돌립니다.
4. 백업과 복구 연습을 합니다.
5. 업그레이드 전 백업으로 되돌린 뒤, 업그레이드 전 마지막 감사 이벤트의 해시가 같은지 확인하고 doctor와 e2e를 돌립니다.
6. 다시 업그레이드합니다.

`infra/testvm/restore-test.sh`는 서버를 잃은 경우의 새 서버 복구를 시험합니다.
1. 설치하고 사용한 뒤, 직원 인증서를 하나 발급하고 백업합니다. 키 묶음은 별도 매체(`--keys-out`)에 씁니다.
2. 백업, 키 묶음, 직원 인증서 폴더만 VM 밖에 남기고 VM을 지웁니다.
3. 빈 서버에서 묶음 서명을 확인하고 `--config-only` → `tether-install` → `--data-only` 순서로 복구합니다. 정책 서명 개인키(USB)는 쓰지 않습니다.
4. 백업 직전 감사 이벤트의 해시, 두 CA와 정책 서명 공개키가 그대로인지, 옛 서버가 발급한 직원 인증서로 로그인되는지 확인하고 doctor와 e2e를 돌립니다.

## 7. 감사 기록 검증
감사 이벤트는 하나씩 앞 이벤트에 해시로 이어져 있습니다(해시 체인). 서버를 믿지 않고도, 고객이 자기 PC에서 이 기록이 바뀌지 않았는지 확인할 수 있습니다.

```bash
# 서버에서: 체인을 파일로 내보냅니다
sudo tether-admin audit export                         # /var/lib/tether/audit-<시각>.jsonl
# 서버 밖에 복사해 둔 백업 폴더(/var/lib/tether/backups의 사본)와 함께, 믿을 수 있는 PC에서
python3 tether-audit-verify audit-<시각>.jsonl --backups <백업 폴더 사본>
#   백업 하나만 기준점으로: --backup <백업 하나의 폴더>, 직접 적어 둔 값: --anchor <이벤트 id>:<해시>
# 서버 안에서 바로 확인(이 서버의 백업을 기준점으로)
sudo tether-admin audit verify
```
- `tether-audit-verify`는 설치 묶음의 `install/`에 있습니다(묶음 서명으로 확인됨). 표준 라이브러리만 쓰는 파이썬 파일 하나이고 Tether 코드를 쓰지 않습니다. 직접 읽어 보고 쓰세요.
- 찾아내는 것:
  - 바뀐 이벤트: 내용이 해시와 맞지 않습니다.
  - 지우거나 순서를 바꾼 이벤트: 앞 이벤트와의 연결이 맞지 않습니다.
  - 체인 전체를 새 해시로 다시 쓴 경우, 끝을 잘라 낸 경우: 서버 밖에 보관한 기준점(백업마다 `backup.json`에 적히는 체인 머리)이 내보낸 파일에 같은 해시로 있는지로 찾습니다.
- 기준점이 서버 안에만 있으면, 서버를 장악한 사람이 기준점까지 바꿀 수 있습니다. 백업을 서버 밖에 복사해 두고(1절), 검증은 그 복사본으로 합니다.
- 백업으로 되돌린 적이 있으면(4절), 그 뒤의 기록은 되돌린 백업에서 다시 이어집니다. `tether-restore`는 복구할 때마다 백업 폴더의 `.restores`에 기록을 남기고, `--backups`는 이 기록을 보고 대체된 기록에서 찍힌 백업을 기준점에서 뺍니다. 되돌린 백업보다 나중이면서 복구 시점보다 먼저 찍힌 백업(`pre-restore` 포함)이 여기에 해당하며, 뺀 이유를 `[skip]`으로 보여 줍니다. 대체되기 전 기록은 그 백업들 안에 그대로 남아 있습니다.
- 기준점이 하나도 없으면 `[warn]`을 냅니다. 이때는 끝을 잘라 내거나 처음부터 다시 쓴 기록을 찾지 못합니다.
- **SIEM이 가진 기록도 기준점입니다**(8절). `--siem <파일>`에 SIEM에서 내보낸 JSON lines를 줍니다. 두 종류를 읽습니다:
  - 조회 API(`GET /v1/audit/events`)로 가져간 이벤트: 이벤트마다 `tether_chain.hash`가 붙어 있어, SIEM이 가진 이벤트 하나하나가 기준점입니다.
  - Policy API 로그의 체인 머리 줄(`tether_audit_anchor`, 한 시간마다): 로그를 수집하는 SIEM이면 이것만으로도 됩니다.
  - 내보낸 시각(파일 첫 줄의 `exported_at`, 또는 `--until`) 뒤에 찍힌 기준점은 아직 내보낸 파일에 없으므로 뺍니다. 복구로 대체된 기록의 기준점은 `--backups`의 `.restores`(또는 `--restores <파일>`)를 보고 뺍니다. 뺀 수는 `[skip]`으로 보여 줍니다.
  ```bash
  python3 tether-audit-verify audit-<시각>.jsonl --backups <백업 폴더 사본> --siem siem-export.jsonl
  ```

해시 계산(다른 도구로 직접 검증할 때):
```
hash = sha256( prev_hash + "|" + event_type + "|" + canonical_json(payload) )
canonical_json: 키 정렬, 구분자 "," ":"(공백 없음), 한글 등은 이스케이프하지 않고 UTF-8
첫 이벤트의 prev_hash: "0" 64개
```
내보낸 파일의 첫 줄은 형식 정보(`tether-audit-chain/1`)이고, 그다음 줄마다 이벤트 하나(`id`, `event_type`, `payload`, `prev_hash`, `hash`)입니다. 이벤트 시각은 `payload.time`(밀리초)에 있고 해시에 포함됩니다.

## 8. 감시와 알림, SIEM 연동
**지표(Prometheus).** Policy API가 `https://<서버 주소>/v1/metrics`에서 Prometheus 형식으로 냅니다. 읽으려면 전용 토큰(`METRICS_TOKEN`)이 있어야 합니다.
```bash
sudo tether-admin metrics       # /etc/tether/monitoring/: 수집 설정(prometheus-job.yml), 토큰, 서버 CA, 알림 규칙
```
- 이 폴더를 회사 Prometheus 서버의 `/etc/tether/` 같은 곳에 복사하고 `prometheus-job.yml`을 `scrape_configs:`에, `tether-alerts.yml`을 `rule_files:`에 넣습니다. 토큰이 들어 있으니 사람에게 넘길 때처럼 비공개로 전달합니다.
- 사람 인증서가 필요한 설치(`AUTH_MODE=mtls` 또는 `DEVICE_CERTIFICATES=on`)에서는 접속에 인증서가 필요하므로 `svc-monitoring` 인증서도 넣어 줍니다. `svc-`로 시작하는 인증서는 사람처럼 로그인할 수 없습니다.
- 지표: 감사 이벤트 수(종류·성공 여부), 모델 요청 수(공급자·상태)·토큰·응답 시간, 사용량 한도 거부(`tether_llm_limit_refusals_total`, 한도 종류별, 9절), 가드레일 차단(방향·규칙), 응답 저장 실패, 활성 세션, 작업 상태, 열린 긴급 해제·보존 명령, 감사 체인 검증 결과, 그리고 `tether-doctor`의 모든 점검 결과(`tether_host_*`: 인증서 남은 날, 마지막 백업·복구 연습 뒤 지난 날, 방화벽, 컨테이너 상태 등).
  - 서버 점검은 `tether-metrics.timer`가 5분마다 `tether-doctor --prometheus`로 만들고, Policy API가 함께 냅니다.
  - 횟수 지표는 Policy API가 다시 시작하면 0부터 셉니다. `rate()`, `increase()`로 보면 됩니다.
- 알림 규칙(`tether-alerts.yml`, 14개): Tether에 접속 불가, 서버 점검 실패·경고·결과 끊김, 인증서 만료 14일 전, 감사 체인 불일치·검증 끊김, 응답 저장 실패, 긴급 해제 열림, 가드레일 오류·차단 급증, 정책 밖 모델 요청 급증(사용량 한도 거부는 빼고 셈), 자체 모델 대기열 포화, 모델 오류율 20% 초과. 규칙은 출고 때마다 promtool 단위 시험을 통과합니다(`make alerts-test`).
  - 의도한 설정 때문에 나는 경고(예: `FIREWALL=off`)는 Alertmanager에서 묵음 처리합니다.

**SIEM 연동.** 감사 이벤트는 OCSF 1.3 형식입니다. 두 가지 방법 중 하나로 가져갑니다.
- **조회(권장):** `GET https://<서버 주소>/v1/audit/events?after_id=<마지막 id>&limit=5000`, `Authorization: Bearer <SIEM_TOKEN>`. 오래된 것부터 주고 `next_after_id`로 이어 받습니다. 이벤트마다 `tether_chain`(해시 체인의 `prev_hash`, `hash`)이 붙어 있어 SIEM에 쌓인 것이 그대로 감사 기록 검증의 기준점이 됩니다(7절). `SIEM_TOKEN`은 `/etc/tether/secrets/secrets.env`에 있습니다. 사람 인증서가 필요한 설치에서는 위의 `svc-` 인증서를 하나 더 발급해 씁니다(`sudo tether-admin user svc-siem`).
- **로그 수집:** Policy API는 모든 이벤트를 표준 출력에 JSON 한 줄씩 씁니다(`sudo tether-admin compose logs policy-api`). Docker 로그를 수집하는 에이전트(Fluent Bit, Vector 등)로 가져갑니다. 이 경로의 이벤트에는 해시가 없고, 대신 한 시간마다(`AUDIT_ANCHOR_INTERVAL`) 체인 머리 줄이 나옵니다:
  `{"time":<밀리초>,"tether_audit_anchor":{"head_id":…,"head_hash":"…","events":…,"ok":true}}`. `ok`가 `false`이면 체인이 깨진 것이므로 SIEM에서 바로 경보로 잡습니다.
- SIEM에서 볼 만한 것: `guardrail.block`·`guardrail.error`(누가, 어떤 규칙), `guardrail.bypass.start`(긴급 해제), `llm.denied`(정책 밖 모델, 그리고 `data.limit`이 있으면 사용량 한도), `session.revoke`(긴급 차단), `audit.content.read`(저장된 대화를 누가 읽었는지), `agent.job.approve`(자기 승인은 `self_approved`).

## 9. 사용량 한도와 GPU 대기열
한도는 사람 단위입니다. 같은 사람이 세션을 여러 개 열어도 합쳐서 셉니다.

**정책(`llm`):**
```yaml
llm:
  max_concurrent_requests: 8        # 한 사람이 동시에 진행할 수 있는 모델 요청
  daily_limits:                     # 하루(USAGE_TIMEZONE 자정 기준) 한도. 빼면 제한 없음
    requests: 5000                  # 모든 공급자 합계
    tokens: 50000000
    anthropic: {tokens: 20000000}   # 공급자 하나만(requests, tokens)
```
- 요청 수는 게이트웨이가 모델에 보내기 전에 Policy API에서 하나씩 예약합니다. 한도에 닿으면 바로 `429`를 돌려주고, `retry-after`는 그날 자정까지 남은 초입니다. 예약을 할 수 없으면(Policy API 장애) 요청을 거부합니다.
- 토큰은 응답이 끝난 뒤 `llm.request` 감사 이벤트에서 더합니다. 그래서 이미 진행 중인 요청만큼은 한도를 넘을 수 있고, 그다음 요청부터 거부됩니다.
- 토큰은 공급자가 알려 준 종류를 모두 더합니다(입력, 출력, 캐시 쓰기·읽기). 다만 `total_tokens`는 다른 값을 합친 것이라 빼고 셉니다.
- 토큰 세기(`count_tokens`)와 모델 목록 조회는 세지 않습니다.
- 한도와 상관없이 모든 사람의 사용량을 첫날부터 셉니다. 기본 정책에는 일일 한도가 주석으로만 들어 있으니, 몇 주 동안 실제 사용량을 본 뒤에 정하세요.

**자체 모델 대기열(`tether.conf`):**
- `LOCAL_MAX_CONCURRENT`(기본 8, 0이면 제한 없음): 자체 모델에 동시에 보내는 요청 수입니다.
- 나머지 요청은 들어온 순서대로 최대 `LOCAL_QUEUE_MAX`(64)개까지 기다립니다. 한 요청이 기다리는 시간은 최대 `LOCAL_QUEUE_TIMEOUT_SECONDS`(120초)입니다.
- 대기열이 가득 찼거나 기다리다 시간이 넘으면 `429`(`retry-after: 10`)를 돌려줍니다. Claude Code와 Codex는 이 응답을 받으면 알아서 다시 시도합니다.
- 기다린 시간은 `llm.request` 이벤트의 `queue_ms`에 남습니다.
- 대기열과 진행 중 요청 수는 게이트웨이 프로세스 메모리에 있으므로 게이트웨이는 하나만 띄웁니다(설치 기본값).

**보기:**
```bash
sudo tether-admin usage               # 오늘, 사람별 요청·토큰(공급자별), 토큰 많은 순
sudo tether-admin usage 2026-12-10    # 지난 날
```
- 관리자 API는 `GET /v1/admin/llm/usage?day=YYYY-MM-DD&user_id=...`이고, 본인 사용량은 `GET /v1/llm/usage`입니다.
- 거부는 모두 `llm.denied` 이벤트로 남습니다. `data.limit`에 거부 이유가 들어갑니다:
  - 일일 한도: `requests`, `tokens`, `<공급자>.requests`, `<공급자>.tokens`
  - 동시 실행 수: `concurrent`
  - 자체 모델 대기열: `gpu_queue`
- 같은 값이 지표 `tether_llm_limit_refusals_total{limit=...}`로도 나옵니다. 자체 모델 대기열 거부가 15분에 10건을 넘으면 알림 `TetherGpuQueueRefusing`이 울립니다.

## 10. 웹 관리 화면
브라우저에서 `https://<서버 주소>/admin/`(직원용 443 포트)을 엽니다. 서버 주소만 열어도 이 화면으로 넘어갑니다. 관리자만 쓸 수 있습니다. OIDC는 `ADMIN_GROUPS`나 `ADMIN_USERS`, 인증서는 인증서 이름이 `ADMIN_USERS`에 있어야 합니다.

**로그인:**
- `AUTH_MODE=oidc`:
  - **회사 계정으로 로그인**을 누르면 코드와 주소가 나옵니다. 그 주소에서 코드를 넣고 로그인하면 화면이 넘어갑니다.
  - `tether` CLI와 같은 로그인 앱(`OIDC_CLIENT_ID`, device flow)을 씁니다. 따로 등록할 것은 없습니다.
  - `DEVICE_CERTIFICATES=on`이면 브라우저에도 그 Mac의 장치 인증서(`.p12`)가 필요합니다.
- `AUTH_MODE=mtls`: 브라우저에 개인 인증서를 넣어야 합니다.
  ```bash
  sudo tether-admin browser secops   # /etc/tether/pki/ca/users/secops/browser.p12와 가져오기 비밀번호
  ```
  - `browser.p12`를 받은 사람은 키체인(macOS)이나 브라우저 인증서 설정에 가져옵니다.
  - 같은 폴더의 `service-ca.crt`도 신뢰하는 인증 기관으로 넣어야 합니다.
  - 비밀번호는 한 번만 출력됩니다. 파일과 다른 경로로 전달하세요.
- 로그인한 토큰은 그 탭에만 있습니다(`sessionStorage`). 탭을 닫으면 다시 로그인합니다.

**화면:**
| 메뉴 | 하는 일 |
|---|---|
| 개요 | 진행 중인 세션, 승인 대기 작업, 가드레일 긴급 해제(지금 끝내기), 법적 보존 명령, 감사 체인 상태(지금 검증), 적용 중인 정책 번들 |
| 작업 승인 | 로컬 에이전트 작업의 지시문·저장소·모델·실행 주기를 보고 승인, 거절, 중지 |
| 세션·긴급 차단 | 진행 중인 세션 목록. 세션 하나, 사람, 작업, 전체를 차단(토큰 만료, 터미널 끊기, 샌드박스 삭제, 발급한 자격증명 회수) |
| 감사 기록 | 최근 기록부터 종류·사람으로 찾기, 이벤트마다 해시와 내용 |
| 사용량 | 날짜별 사람의 요청·토큰(공급자별) |

- 승인, 거절, 중지, 차단, 긴급 해제 종료는 이유를 받아 감사 기록에 남깁니다. 화면에서 한 일도 API와 같은 이벤트로 남습니다(행위자는 로그인한 관리자).
- 긴급 차단이 일부만 됐다면(`502`) 빨간 알림에 남은 일이 나옵니다. [사고 대응](incident-response.md)대로 마무리하세요.
- 화면은 Policy API가 내보내는 파일(`/admin/index.html`, `console.js`, `console.css`, 글꼴)입니다. 인터넷이 없는 설치에서도 그대로 보이도록 글꼴까지 서버에 들어 있습니다. 외부 스크립트나 인라인 스크립트가 없고, 콘텐츠 보안 정책(`script-src 'self'`, `frame-ancestors 'none'`)으로 다른 곳의 코드를 막습니다.
- 서버 데이터는 모두 글자로만 그리고 HTML로 해석하지 않으므로, 감사 기록에 들어간 문자열이 화면에서 실행되지 않습니다.
- 샌드박스용 문(서버 안의 `127.0.0.1:443`)에서는 이 화면에 닿지 않습니다.

## 아직 없는 것
- 주소가 바뀐 새 서버로의 복구 시험(`restore-test.sh`는 같은 주소로 복구한다. 주소가 바뀌면 서버 인증서를 새로 발급한다)
- 서버 밖 백업 복사 자동화(지정한 NFS·S3로 내보내기), 백업 파일 자체의 암호화(키 묶음을 관리자 공개키로 암호화)
- 정책 서명 키 분실 시 교체 절차(새 키 쌍으로 다시 서명, 공개키 교체)
