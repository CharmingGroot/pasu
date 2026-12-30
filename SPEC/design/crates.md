# 크레이트 구성

`pasu-daemon`은 #232, `pasu-inspect-pii-kr`은 #233에서 통합함. 나머지 두 개는 진행 중인 PR을 병합한 뒤에 함.

`release/v0.5`(9db4681)의 워크스페이스 멤버 19개를 조사함. 아무 데서도 사용하지 않는 크레이트는 없음. 한 곳에서만 사용하거나 항상 함께 사용하는 것 네 개를 합침.

| 합칠 크레이트 | 옮길 곳 | 근거 | 외부 영향 |
|---|---|---|---|
| `pasu-daemon` (288줄) | `pasu-cli`의 두 번째 실행 파일 | 의존하는 pasu 크레이트가 모두 `pasu-cli`의 의존에 포함됨 | 실행 파일 이름 `pasu-daemon`을 유지하므로 없음 |
| `pasu-inspect-pii-kr` (104줄) | `pasu-pii-kr`의 선택 기능 | `pasu-proxy`만 사용하는 연결 코드. 기본 기능에서 제외하면 `pasu-pii-kr`은 계속 단독으로 사용할 수 있음 | crates.io에 0.3.0이 있음. 다음 버전부터 배포하지 않고 옮긴 곳을 안내함 |
| `pasu-correlation` (1,037줄) | `pasu-analyze`의 모듈 | `pasu-analyze`만 사용함 | 배포한 적 없음 |
| `pasu-integrity` (493줄) | `pasu-observe`의 모듈 | 두 크레이트를 `pasu-cli`와 `pasu-analyze`가 항상 함께 사용함 | 배포한 적 없음 |

유지하는 것: `pasu-ebpf`와 `pasu-ebpf-common`(커널 쪽과 사용자 쪽의 빌드 대상이 다름), `pasu-events`와 `pasu-core`(서로 독립), `pasu-journal`(SQLite 의존을 분리함), `pasu-inspect-presidio`(Presidio 규칙 파일을 읽는 독립 기능), 나머지 실행 크레이트.

순서: 앞의 두 개는 열린 PR이 고치는 크레이트 소스와 겹치는 부분이 적어 먼저 할 수 있음. `pasu-correlation`은 #227, #229, #230 뒤에, `pasu-integrity`는 #217, #227 뒤에 함. 먼저 옮기면 해당 PR을 다시 작성해야 함.
