# <img src="docs/logo.svg" width="38" align="absmiddle" alt=""> pasu

[![CI](https://github.com/CharmingGroot/pasu/actions/workflows/ci.yml/badge.svg?branch=release%2Fv0.5)](https://github.com/CharmingGroot/pasu/actions/workflows/ci.yml?query=branch%3Arelease%2Fv0.5)
[![crates.io](https://img.shields.io/crates/v/pasu-proxy.svg?label=pasu-proxy)](https://crates.io/crates/pasu-proxy)
[![License](https://img.shields.io/badge/license-Apache--2.0-46505b.svg)](LICENSE)

**AI 에이전트의 도구 호출과 Linux에서 관측한 행위를 대조하는 Rust 보안 도구입니다.**

[English](README.en.md) · [배포](docs/deployment.md) · [연동](integrations/README.md) · [아키텍처](SPEC/README.md) · [로드맵](SPEC/releases.md) · [기여](CONTRIBUTING.md)

## 어떤 호출을 허용했고, 실제로 무슨 일이 일어났을까요?

두 건의 `read_file` 요청이 정책 검사를 통과했습니다. 같은 작업자 프로세스에서 파일 열기 시도가 한 번 기록됐습니다. 두 호출 중 어느 쪽이 원인이었을까요?

pasu는 도구 요청과 정책 판정, 승인 내역을 커널 이벤트와 대조합니다. 두 호출을 구별할 근거가 부족하면 **둘 다 원인 후보로 남깁니다.** **승인 범위를 벗어났는지** 판정하는 기능은 v0.6에서 구현할 계획입니다.

> **개발 브랜치 `release/v0.5`** · 아래 예제는 이 브랜치의 소스를 사용합니다. crates.io 0.3.0 패키지에는 실행 타임라인과 `pasu-analyze`가 포함되지 않습니다. [배포 범위](SPEC/crate-rollout.md) · [변경 이력](CHANGELOG.md)

## 아키텍처

![앱의 도구 요청, 가드의 판정과 승인 기록, Linux 관측을 읽기 전용으로 분석해 어느 실행과 호출에 연결되는지 각각 평가하는 구조](docs/architecture.svg)

`pasu-analyze`는 저장된 기록을 읽습니다. 프록시나 커널 가드를 가동하지 않아도 분석할 수 있습니다. 앱이 보낸 호출 ID는 요청과 판정을 연결할 때 쓰입니다. 같은 ID만으로 특정 호출이 파일 열기를 시도했다고 확정할 수는 없습니다.

## 실행 기록 재생하기

Linux 또는 macOS에서 Rust 1.86 이상, C 컴파일러와 `jq`가 필요합니다. 저장소의 [합성 기록 8건](SPEC/controls/inputs/shared-worker.json)으로 시작합니다. 모델 API 키, 관리자 권한, 실행 중인 에이전트가 필요 없습니다.

```sh
git clone --branch release/v0.5 https://github.com/CharmingGroot/pasu.git
cd pasu

records=$(mktemp) &&
  jq -c '.records[]' SPEC/controls/inputs/shared-worker.json > "$records" &&
  cargo run --quiet --locked -p pasu-analyze -- replay --events "$records"
```

```text
run run-1 (complete)
  pasu.ebpf/boot-1:open:3500:700  run membership: candidate
  cause: candidate [run-1/call_a, run-1/call_b]
```

출력에서 실행 한 건을 발췌해 줄을 나눴습니다. `complete`는 입력 8건을 모두 처리했다는 뜻입니다.

| 질문 | 예제에서 확인할 수 있는 근거 |
| --- | --- |
| 누가 승인했는가? | 두 판정 모두 `allow`입니다. `approvals` 목록이 비어 있어 사람의 승인 여부는 알 수 없습니다. |
| 실제로 무엇을 했는가? | PID 700의 파일 열기 시도 한 건이 기록됐습니다. 파일 내용을 읽었는지는 알 수 없습니다. |
| 어느 실행과 호출에 연결되는가? | 관측 품질이 `partial`이어서 `run-1`은 후보입니다. 같은 작업자를 공유한 `call_a`와 `call_b` 중 원인을 가릴 수 없습니다. |
| 승인 범위를 벗어났는가? | 이 기록에는 승인 당시 허용한 파일 범위가 없습니다. 이탈 여부는 미확인입니다. |

[전체 JSON 결과](SPEC/examples/replay-shared-worker.json)와 [판정 기준](SPEC/observation.md#evidence-levels)을 함께 확인할 수 있습니다.

## 콘솔에서 비교하기

```sh
cargo run --locked -p pasu-ui --example ui_demo
```

터미널에 표시된 로컬 주소를 열고 **Runs**를 선택합니다. `shared-worker-1`과 `dedicated-workers-1`을 비교하면 호출별 작업자 기록이 판정에 미치는 영향을 볼 수 있습니다.

![합성 보고서의 실행 7건을 종료 기록, 입력 처리 상태, 원인이 확인된 행위 수로 비교하는 pasu 콘솔](docs/timeline.png)

데모는 [합성 보고서](SPEC/timeline/README.md)와 [모의 송신 제어 화면](docs/console.png)을 사용합니다. 호스트의 네트워크 정책은 바뀌지 않습니다. 이 브랜치에서 **Runs**는 `pasu-ui` 라이브러리와 데모가 제공하며, 프록시의 `--ui`만으로는 열리지 않습니다.

## 구성 요소 선택

| 목적 | 구성 요소 | 적용 범위 |
| --- | --- | --- |
| 실행 조사 | [`pasu-analyze`](SPEC/observation.md) | JSONL, SQLite 저널, OTLP/JSON 파일을 읽고 행위가 속한 실행과 원인 후보를 구분합니다. |
| Linux 행위 관측과 송신 제어 | [`pasu run` · `pasu-daemon`](docs/deployment.md) | cgroup v2에 연결한 eBPF 필터로 목적지 IP를 검사합니다. `pasu run`은 실행 기록도 수집할 수 있습니다. |
| 도구 호출 검토 | [`pasu-proxy`](crates/pasu-proxy/README.md) | 프록시를 통과하는 모델 응답에서 도구 이름을 검사해 허용·거부하거나 승인을 요청합니다. |

각 구성 요소를 독립적으로 사용할 수 있습니다. `pasu run`은 모델 요청을 프록시로 자동 전달하지 않습니다. 두 제어를 함께 쓰려면 에이전트의 API 주소와 Linux 실행 환경을 각각 설정합니다. 분석 결과는 가드 판정을 변경하지 않습니다.

### Linux 송신 제어와 기록

- **실행 환경** — [Linux 빌드와 배포](docs/deployment.md)에 따라 전용 cgroup과 eBPF 로드 권한을 준비합니다. 호스트 루트 cgroup에 필터를 연결하면 관리 연결도 끊길 수 있습니다. 가드와 별개로 에이전트 권한과 격리 환경을 설정합니다. macOS와 Windows에서는 커널 송신 제어를 지원하지 않습니다.
- **송신** — 커널은 IP와 정확한 호스트 이름을 해석한 주소를 사용합니다. 도메인 접미사 규칙과 TLS 본문은 검사하지 않습니다. 루프백과 일부 IPv6 주소에는 [예외](docs/deployment.md#notes)가 있습니다. 연결 시도만으로 전송 성공을 판단할 수 없습니다.
- **관측** — `pasu run --events FILE`은 실행 경계, 프로세스 실행, 연결 시도를 기록합니다. `--watch-path`는 지정한 절대 경로 접두사에 대한 파일 열기 시도를 추가로 기록합니다. 상대 경로와 링크를 해석하지 않으므로 관측이 누락될 수 있습니다.
- **무결성** — `FILE`과 `FILE.chain`을 함께 보관하고 에이전트의 쓰기를 제한합니다. 기록이 끝난 뒤 `pasu-analyze verify --events FILE`로 검사합니다. 전체 재작성이나 두 파일의 동시 잘림을 판단하려면 별도로 보관한 [외부 기준점](SPEC/integrity.md)이 필요합니다.

### 모델 API와 승인

[예제 정책](deploy/rules.yaml)은 `transfer_funds`에 승인을 요구합니다. [규칙 엔진](crates/pasu-rules/README.md)은 첫 번째로 일치하는 규칙을 적용하며 도구 이름을 비교합니다. 이 예제에서는 송금액이나 수신자를 검사하지 않습니다.

```sh
cargo build --locked -p pasu-proxy --bin pasu-proxy

registry=$(mktemp) &&
  printf 'approvers:\n' > "$registry" &&
  ./target/debug/pasu-proxy --issue-approver reviewer >> "$registry" &&
  ./target/debug/pasu-proxy --policy deploy/rules.yaml \
    --upstream https://api.openai.com --listen 127.0.0.1:8788 \
    --ui 127.0.0.1:8789 --approvers "$registry"
```

- **연결** — 클라이언트의 API 기본 주소를 `http://127.0.0.1:8788/v1`로 설정하면 실제 요청이 OpenAI로 전달됩니다. 내부 모델을 사용할 때는 먼저 `--upstream`을 변경합니다.
- **승인** — 시작할 때 출력되는 URL로 콘솔에 접속합니다. 승인·거부에는 등록된 승인자의 별도 토큰이 필요합니다. 발급 명령은 토큰을 표준 오류에 한 번 출력하고 등록 파일에는 식별자와 해시를 저장합니다. 에이전트가 두 자격 증명과 등록 파일에 접근하지 못하게 하세요. 승인자 미등록 또는 시간 초과 시 요청을 거부합니다. [승인 절차](SPEC/approval.md)
- **호환성** — OpenAI Chat Completions·Responses, Anthropic과 Gemini를 지원합니다. 스트리밍 응답은 모아서 검사합니다. 지원하지 않는 경로는 기본 거부하며 `--passthrough-path`에 등록한 경로는 검사 없이 전달합니다. [Envoy ext_proc · LiteLLM 연동](integrations/README.md)

저널에 판정을 저장하려면 `pasu-proxy` 빌드에 `--features journal`을 추가하고 실행 시 `--journal PATH`를 지정합니다. [저널](SPEC/journal.md)과 [OTLP/JSON 파일](SPEC/events.md)은 재생 입력으로 사용할 수 있습니다. 이 브랜치에서는 실시간 OTLP 수신을 제공하지 않습니다.

<details>
<summary>프롬프트 검사와 마스킹 옵션</summary>

프롬프트 검사는 기본적으로 꺼져 있습니다. 아래 옵션을 프록시 명령에 추가합니다. 차단 조건이 마스킹보다 우선합니다.

| 옵션 | 동작 |
| --- | --- |
| `--block-pii-kr` | 한국 개인정보 규칙에 일치하는 요청 차단 |
| `--block-pii-kr --redact` | 일치 구간을 자리표시자로 치환 |
| `--block-pii-kr --redact --block-rule ko-rrn` | 주민등록번호는 차단하고 나머지 일치는 마스킹 |
| `--presidio-rules recognizers.yaml --presidio-min-score 0.5` | 지원하는 Presidio 정규식과 금지 목록 가져오기 |

[한국 개인정보 검사기](crates/pasu-pii-kr/README.md) · [Presidio 규칙 범위](crates/pasu-inspect-presidio/README.md). 프롬프트 검사 대상에 모델 응답 본문은 포함되지 않습니다.

</details>

## 로드맵

| 단계 | 확인할 수 있는 내용 |
| --- | --- |
| v0.5 개발 브랜치 | 기록된 요청·판정·승인 내역과 Linux 행위를 대조해 행위가 속한 실행과 원인 후보를 표시합니다. |
| v0.6 계획 | [승인 당시 정책과 범위](https://github.com/CharmingGroot/pasu/issues/168)를 재구성하고 실행별·호출별로 [범위 이탈](https://github.com/CharmingGroot/pasu/issues/169)을 판정합니다. |
| v0.7 계획 | 근거별 기여도를 표시하고 같은 기록으로 위험 점수를 재현합니다. |
| v0.8 계획 | 외부 관측원을 추가하고 분석 결과를 SIEM과 OpenTelemetry로 내보냅니다. |

버전은 [릴리스 계획](SPEC/releases.md)의 목표입니다. 위험 점수에 따른 자동 대응 일정은 정해지지 않았습니다.

## 개발과 검증

```sh
cargo test --locked
cargo test --locked -p pasu-analyze -p pasu-correlation -p pasu-observe
```

첫 명령은 기본 멤버를, 두 번째는 [실행 귀속 대조군](SPEC/controls/README.md)과 재생 결과를 검사합니다. 커널 집행은 [Linux 권한 테스트](.github/workflows/ci.yml)에서 별도로 확인합니다.

- **운영** · [운영 예제](docs/operations.md) · [프록시 이미지](deploy/proxy/Dockerfile) · [Docker Compose](deploy/docker-compose.yml) · [Kubernetes 사이드카](deploy/proxy/k8s-sidecar.yaml) · [Linux 배포](deploy/k8s/)
- **구현** · [크레이트 조합](docs/adapting.md) · [이벤트 계약](SPEC/events.md) · [저널](SPEC/journal.md) · [의존 관계](SPEC/README.md#cargo-dependencies)
- **프로젝트** · [릴리스](https://github.com/CharmingGroot/pasu/releases) · [마일스톤](https://github.com/CharmingGroot/pasu/milestones) · [보안 문제 비공개 신고](SECURITY.md) · [Apache 2.0](LICENSE)
