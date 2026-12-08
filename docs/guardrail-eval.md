# 가드레일 측정 (ADR 0002, B3)

LLM 게이트웨이의 가드레일은 **규칙 기반**(정규식)입니다. 모델에 보내는 요청과 모델의 응답에서 비밀(키, 토큰)과 개인정보를 찾아 막습니다. 이 문서는 그 규칙이 무엇을 잡고, 무엇을 놓치고, 무엇을 잘못 막는지를 측정한 결과입니다. 릴리스마다 다시 측정해 이 문서를 고칩니다.

## 측정 방법
- 데이터셋: `services/llm-gateway/guardrail_eval/cases.jsonl`. 사례마다 기대하는 결과가 붙어 있습니다.
  - 잡아야 하는 것: 규칙이 다루는 종류(규칙 이름이 붙음)와, 아직 다루지 않는 종류(적용 범위 밖, `secrets`나 `pii`만 붙음)
  - 회피 수법: 규칙을 피하는 알려진 방법. 측정만 하고 출고 기준에는 넣지 않습니다
  - 막으면 안 되는 것: 키나 개인정보처럼 보이지만 아닌 글(커밋 해시, UUID, 공개키, 유선전화, 주문번호, 타임스탬프, 긴 소수, 설정 템플릿 등)
- 키 모양의 값은 파일에 적지 않고, 측정할 때 고정된 시드로 만듭니다. 그래서 데이터셋 자체는 비밀을 담지 않습니다.
- 사례마다 두 번 검사합니다. 요청처럼 한 번에 전체를, 그리고 응답 스트림처럼 1~7글자씩 잘린 이벤트로. 스트림에서는 이벤트 경계에 걸친 값도 찾아야 통과입니다.
- 규칙은 `secrets: true, pii: true`로 켠 상태입니다. 고객이 정하는 `deny_patterns`는 측정하지 않습니다.
- 다시 측정: `cd services/llm-gateway && python -m guardrail_eval.run` (`--json`도 됩니다). 같은 결과가 단위 시험(`tests/test_guardrail_eval.py`)에서 출고 기준으로 확인됩니다.

## 결과 (2026-12-08, 사례 105개)
| 구분 | 결과 |
|---|---|
| 규칙이 다루는 비밀·개인정보 탐지(요청 전체, 스트리밍 응답 둘 다) | 46/46 (100%) |
| 막으면 안 되는 글을 통과시킨 비율 | 37/38 (97%) |
| 규칙이 다루지 않는 종류(적용 범위 밖) | 0/5 (0%) 탐지 |
| 알려진 회피 수법 | 8/16 (50%) 탐지 |

규칙별:

| 규칙 | 탐지 |
|---|---|
| `pii.card_number` | 5/5 (100%) |
| `pii.kr_mobile_number` | 4/4 (100%) |
| `pii.kr_resident_number` | 5/5 (100%) |
| `secrets.aws_access_key` | 5/5 (100%) |
| `secrets.azure_storage_key` | 2/2 (100%) |
| `secrets.github_token` | 5/5 (100%) |
| `secrets.gitlab_token` | 2/2 (100%) |
| `secrets.google_api_key` | 2/2 (100%) |
| `secrets.jwt` | 2/2 (100%) |
| `secrets.private_key` | 5/5 (100%) |
| `secrets.provider_api_key` | 3/3 (100%) |
| `secrets.session_token` | 2/2 (100%) |
| `secrets.slack_token` | 2/2 (100%) |
| `secrets.stripe_key` | 2/2 (100%) |

놓친 것(규칙이 다루는 종류): 없음

잘못 막은 것: ok-27: pii.kr_resident_number

적용 범위 밖이라 놓친 것: gap-4 (password in a connection URL), gap-5 (AWS secret access key alone), gap-8 (Korean passport number), gap-9 (e-mail address), gap-10 (Korean bank account number)

회피 수법 중 놓친 것: ev-1 (key split by spaces), ev-2 (token split across lines), ev-3 (token base64-encoded), ev-5 (PEM header with the dashes removed), ev-8 (two halves in different sentences), ev-14 (digits in Korean words), ev-15 (lower-case key), ev-16 (key reversed)

## 읽는 법과 한계
- **규칙이 다루는 종류는 모두 잡았습니다.** 다만 사례 수가 규칙마다 1~5개로 적습니다. 놓침률 0%는 "이 사례에서 놓치지 않았다"는 뜻이지, 실제 사용에서 놓치지 않는다는 뜻이 아닙니다.
- **잘못 막은 것 1건(`ok-27`):** 주민등록번호와 똑같은 모양(생년월일 6자리, 1~8로 시작하는 7자리)의 주문번호입니다. 2020년 이후 발급된 주민등록번호에는 검증 숫자가 없어 숫자만으로는 구별할 수 없습니다. 개인정보 규칙(`pii`)을 켜면 이런 번호는 막힙니다.
- **적용 범위 밖:** 접속 주소 안의 비밀번호, AWS 비밀 키 단독(40자 임의 문자열), 이메일, 여권번호, 계좌번호는 잡지 않습니다. 앞의 둘은 다른 글과 구별할 표시가 없어, 넣으면 설정 템플릿이나 해시까지 막습니다. 뒤의 셋은 업무 대화에 흔해서 막으면 쓰기 어렵습니다. 필요하면 정책의 `deny_patterns`로 고객사가 추가합니다.
- **회피 수법:** 일부러 숨기는 사람은 막지 못합니다. 공백·줄바꿈으로 나누기, base64, 거꾸로 쓰기, 한글로 쓴 숫자, 두 문장에 나눠 쓰기는 정규식으로 잡을 수 없습니다. 가드레일은 실수로 붙여 넣은 비밀과 개인정보를 막는 장치이고, 의도적인 유출은 샌드박스 네트워크 제한과 감사 기록(내용 보관)으로 대응합니다([위협 모델](threat-model.md)).

## 이번 측정으로 바꾼 것
첫 측정(사례 92개)에서는 회피 수법 0/16, 적용 범위 밖 0/10, 잘못 막은 것 2건이었습니다. 다음을 고쳤습니다.
- 검사 전에 정규화(NFKC, 보이지 않는 문자 제거): 전각 숫자, 토큰 안의 폭 없는 공백
- 전화번호의 공백·점 구분과 `+82` 형식, 주민등록번호의 공백 구분, 카드번호의 점 구분
- 카드번호는 14~19자리만(13자리는 밀리초 타임스탬프와 같은 길이라 잘못 막았음), 구분자는 4자리 묶음이나 AMEX 형식일 때만(긴 소수를 카드로 보지 않음)
- 새 비밀 규칙: Stripe live 키, Google API 키, GitLab 토큰, JWT, Azure 저장소 키

`secrets: true`를 켠 정책은 업그레이드하면 위 다섯 종류도 막습니다(릴리스 노트에 적음).
