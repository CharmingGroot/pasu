# <img src="docs/logo.svg" width="40" align="absmiddle" alt=""> pasu

**AI 에이전트가 요청한 일과 실제로 한 일을 실행 단위로 기록하고 정책으로 제한합니다.**

[English](README.en.md) · [배포](docs/deployment.md) · [크레이트 조합](docs/adapting.md) · [운영 예제](docs/operations.md) · [릴리즈](https://github.com/CharmingGroot/pasu/releases) · [Apache 2.0](LICENSE)

LLM 게이트웨이는 모델과 주고받은 요청을 봅니다. 에이전트가 실행한 프로세스와 그 프로세스가 직접 연 연결은 게이트웨이를 지나지 않습니다. pasu는 Linux 커널에서 실행별 행위를 기록하고 허용하지 않은 연결을 차단합니다. 이미 사용하는 게이트웨이에는 도구 호출 판정으로 연결합니다.

| 위치 | 확인하는 것 | 강제하는 것 |
| --- | --- | --- |
| 게이트웨이 또는 프록시 | 모델이 요청한 도구 호출과 프롬프트 | 정책에 따른 거부와 사람의 승인 |
| Linux 커널 | 실행한 프로그램, 연결 시도와 부모 프로세스 | 허용 목록에 없는 주소로의 송신 차단 |

두 위치의 기록은 같은 [이벤트 형식](SPEC/events.md)을 사용하고 실행 식별자로 구분합니다. 프롬프트, 도구 인자와 응답 본문은 기록하지 않습니다.

## 로컬 데모

Rust와 Cargo가 설치된 환경에서 저장소 루트로 이동합니다. 아래 명령을 실행한 후 터미널에 출력된 로컬 주소를 열고 **Egress** 탭을 선택합니다.

```sh
cargo run --locked -p pasu-ui --example ui_demo
```

데모는 모의 소켓을 사용합니다. IP를 추가하거나 삭제해도 실제 네트워크 정책은 바뀌지 않습니다. 아래는 개발 중인 콘솔의 예시 화면입니다.

![pasu 송신 화면에서 커널 필터 연결 상태, 허용 주소와 정책을 확인하는 모습](docs/console.png)

## 현재 범위

| 기능 | 구성 | 상태 |
| --- | --- | --- |
| 도구 호출의 허용, 거부와 승인 | `pasu-proxy`, Envoy ext_proc, LiteLLM | 0.3.0 |
| Linux cgroup의 송신 제한 | `pasu run`, `pasu-daemon` | 0.3.0 |
| 프롬프트의 개인정보 검사와 마스킹 | 프록시의 검사기 | 0.3.0 |
| 시각을 포함한 판정 기록의 저장과 재생 | `pasu-proxy --journal` | 개발 중 |
| 실행별 프로그램 실행, 연결 시도와 지정 경로의 파일 열기 기록 | `pasu run --events` | 개발 중 |
| 요청과 행위의 연결, 위험 점수 | | [계획](https://github.com/CharmingGroot/pasu/milestones) |
| OpenTelemetry GenAI 규약에 따른 수신과 송신 | | [계획](https://github.com/CharmingGroot/pasu/issues/155) |

개발 중인 기능은 릴리즈 브랜치에 있으며 crates.io에는 0.3.0이 배포돼 있습니다.

프록시는 도구가 직접 연 소켓을 볼 수 없습니다. 커널 가드는 TLS 본문을 해석하지 않으므로 허용된 주소로 보낸 데이터의 내용을 알 수 없습니다. 판정과 승인 화면이 이미 게이트웨이에 있으면 커널 가드와 기록만 사용할 수 있습니다.

## 정책 작성

[예제 정책](deploy/rules.yaml)은 위에서부터 처음 일치한 규칙을 적용합니다. 다음 예제는 모델 서버의 주소를 허용하고 송금 도구에 승인을 요구합니다.

```yaml
rules:
  - name: allow-model
    match: { host: api.openai.com }
    action: allow
  - name: review-transfer
    match: { tool: transfer_funds }
    action: ask
    reason: Review the transfer before sending
default: deny
```

### 프록시 실행

```sh
cargo run --locked -p pasu-proxy --bin pasu-proxy -- \
  --policy deploy/rules.yaml --upstream https://api.openai.com \
  --listen 127.0.0.1:8788 --ui 127.0.0.1:8789
```

에이전트의 API 기본 주소를 `http://127.0.0.1:8788/v1`로 지정합니다. 이 예제는 실제 요청을 OpenAI로 전달합니다. 내부 모델을 사용하려면 `--upstream`을 변경합니다. 승인 화면은 시작할 때 접근 토큰이 포함된 URL을 한 번 출력합니다. URL을 연 사람은 누구나 승인할 수 있으므로 에이전트가 출력을 읽지 못하게 하세요. 승인자가 없거나 대기 시간이 지나면 요청은 거부됩니다.

OpenAI 호환, Anthropic, Gemini 형식을 지원합니다. SSE 응답은 전체 스트림을 모은 뒤 도구 호출을 검사합니다.

- 임베딩이나 파일처럼 형식에 정의되지 않은 경로는 거부합니다. 검사 없이 전달할 경로는 `--passthrough-path`로 지정합니다.
- 해석할 수 없는 모델 응답은 거부합니다. 검사기를 켜면 해석할 수 없는 프롬프트도 거부합니다.
- 프록시가 모으는 본문 크기는 `--max-request-bytes`(32 MiB)와 `--max-response-bytes`(64 MiB)로 제한합니다.

### 기존 게이트웨이에 연결

Envoy 계열 게이트웨이와 LiteLLM에서 같은 판정을 호출할 수 있습니다. 트래픽은 기존 게이트웨이가 계속 전달합니다.

```sh
# Envoy, Envoy Gateway, agentgateway의 ext_proc
pasu-proxy --frontend ext-proc --listen 0.0.0.0:8791 --policy deploy/rules.yaml

# LiteLLM 가드레일
pasu-proxy --frontend litellm --listen 127.0.0.1:8790 --policy deploy/rules.yaml
```

요청과 응답 본문을 pasu에 전달하고 게이트웨이의 장애 처리 방식은 차단으로 유지하세요. LiteLLM의 스트리밍 응답을 보류하려면 제공하는 가드레일을 사용해야 합니다. 설정과 측정한 제한은 [연동 문서](integrations/README.md)에 있습니다.

### Linux 송신 정책

커널 가드는 Linux, cgroup v2, eBPF를 로드할 권한이 필요합니다. 전용 cgroup을 사용하세요. 호스트 루트 cgroup에 적용하면 관리 연결까지 차단할 수 있습니다. `pasu run`으로 실행한 명령의 권한과 격리 범위는 별도로 확인하세요.

```sh
sudo pasu-daemon --policy deploy/rules.yaml --cgroup-path /sys/fs/cgroup/my-agent
```

IP 주소는 직접 등록하고 정확한 도메인 이름은 주기적으로 다시 조회합니다. 도메인 접미사 규칙과 도구 승인 조건은 커널에서 평가하지 않습니다. DNS와 필요한 종속 서비스가 허용되는지 확인하세요.

## 실행 기록

`--events`를 지정하면 실행의 시작과 종료, 그 사이에 cgroup 안에서 실행한 프로그램과 연결 시도를 JSON 행으로 기록합니다. `--watch-path`로 지정한 경로 아래의 파일 열기도 함께 기록합니다. 기록 파일은 가드된 명령이 쓸 수 없는 위치에 두세요.

```sh
sudo pasu run --policy deploy/rules.yaml --events /var/log/pasu/run.jsonl \
  --watch-path /etc/ --watch-path /home/agent/.ssh/ -- ./agent
```

```json
{"kind":"run_start","claimed_run":"…","scope":{"cgroup":11725,"generation":1704709300000}}
{"kind":"process_start","target":{"path":"/usr/bin/curl"},"process":{"pid":32632},"parent":{"pid":32630}}
{"kind":"connect_attempt","target":{"endpoint":{"host":"203.0.113.9","port":443}},"process":{"pid":32632}}
{"kind":"run_end","claimed_run":"…"}
```

예시는 일부 필드만 표시했습니다. 두 실행을 동시에 수행해도 각 기록은 자신의 cgroup과 수명 구간에만 연결됩니다. 구간 밖의 기록은 실행에 연결하지 않고 확인 불가로 표시합니다. 저장하지 못한 기록의 건수는 공백 기록에 포함합니다. 프로세스가 종료하지 않은 실행에는 종료 기록을 생략합니다. 파일 열기는 명령이 전달한 경로 문자열로 비교하므로 상대 경로와 링크를 거친 접근은 기록되지 않을 수 있습니다.

## 요청 검사와 마스킹

검사기는 기본적으로 꺼져 있습니다. 프록시 실행 명령에 필요한 옵션을 추가합니다.

| 옵션 | 동작 |
| --- | --- |
| `--block-pii-kr` | 한국 개인정보 규칙에 일치하는 요청을 차단 |
| `--block-pii-kr --redact` | 일치한 구간을 복원할 수 없는 자리표시자로 변경 |
| `--block-pii-kr --redact --block-rule ko-rrn` | 주민등록번호는 차단하고 나머지는 마스킹 |
| `--presidio-rules recognizers.yaml --presidio-min-score 0.5` | 지원하는 Presidio 정규식과 금지 목록을 불러옴 |

차단과 마스킹 규칙이 겹치면 차단이 우선합니다. [한국 개인정보 검사기](crates/pasu-pii-kr/README.md)는 정규식과 검증식을 사용합니다. 이름처럼 정해진 형식이 없는 정보나 모델 응답 본문은 보호 범위 밖입니다. [Presidio 가져오기](crates/pasu-inspect-presidio/README.md)는 지원하지 않는 패턴과 낮은 점수를 보고합니다.

## 배포와 개발

- [프록시 이미지](deploy/proxy/Dockerfile) · [Kubernetes 사이드카](deploy/proxy/k8s-sidecar.yaml) · [Docker Compose](deploy/docker-compose.yml) · [Linux 배포](deploy/k8s/)
- [구성 가이드](docs/deployment.md) · [검사기·정책·감사 확장](docs/adapting.md) · [CI](https://github.com/CharmingGroot/pasu/actions/workflows/ci.yml)
- [기여 규칙](CONTRIBUTING.md) · [보안 문제 비공개 신고](SECURITY.md) · [변경 이력](CHANGELOG.md)

```sh
cargo test --locked
cargo bench -p pasu-rules -p pasu-proxy
```

기본 테스트에는 커널 집행 검증이 포함되지 않습니다. [Aya](https://github.com/aya-rs/aya) 기반 커널 코드는 Linux에서 nightly와 `bpf-linker`로 빌드하고 별도 환경에서 시험합니다. YAML 문법은 [Falco](https://github.com/falcosecurity/falco)에서 아이디어를 얻었습니다. Falco 룰 전체를 실행하는 기능은 없습니다.

실행 내 관계 구성과 상관분석, 위험 점수와 점수 개선은 [로드맵](https://github.com/CharmingGroot/pasu/milestones)에서 추적합니다.
