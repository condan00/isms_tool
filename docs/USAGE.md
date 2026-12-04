# 사용법

세 가지 실행 방법이 있습니다. CLI와 GUI는 같은 엔진과 같은 흐름(점검 → 선택 조치 → 자동 재점검 → 가이드·결과 저장 → 스냅샷 복구)을 사용합니다.

## 1. 터미널(CLI)

```bash
./build.sh
sudo ../isms_run          # isms_tool 폴더와 같은 위치에 isms_run 이 생성됨
```

## 2. 데스크톱 화면(GUI)

```bash
python3 build-GUI.py      # tkinter 등 필요한 패키지 자동 설치
sudo ../isms_run_gui      # 데스크톱 화면에서 실행
```

- 패키지 수동 설치: Rocky `sudo dnf install -y python3-tkinter` / Ubuntu `sudo apt install -y python3-tk python3-venv`
- 화면이 뜨지 않으면(sudo 가 사용자 화면에 접속하지 못하는 경우) 일반 계정으로 한 번 실행: `xhost +SI:localuser:root`
- 빌드 없이 소스로 바로 실행: `python3 build-GUI.py --run` (점검·조치는 sudo 필요)
- 모든 화면에 뒤로/취소 버튼이 있고 `Esc` 키로도 돌아갈 수 있습니다.
- 스냅샷 복구는 **스냅샷 선택 → 항목 선택 → 확인** 순서이며, 단계마다 뒤로 갈 수 있습니다.

## 3. 여러 서버 일괄 점검: `isms_lite_check.sh`

빌드와 파이썬이 필요 없고, 점검만 하며 시스템을 바꾸지 않습니다.

```bash
sudo bash isms_lite_check.sh
```

- 터미널에서는 OS 선택 메뉴(1. Rocky 2. Ubuntu)가 나오고, Ansible 같은 비대화형 실행에서는 OS를 자동 판별합니다.
- 취약한 항목만 서버 이름과 함께 한 줄씩 출력하고, 마지막 줄에 요약합니다.

```text
vm  U-02  비밀번호 정책 미충족 ...
vm  U-18  1개 파일이 기준 미달 ...
vm  vuln: U-02, U-18          # 취약 항목이 없으면  vm  vuln: X
```

- 점검 스크립트가 실패한 항목은 `vm  U-XX  ERROR ...` 로 표시합니다. 취약 또는 오류가 있으면 종료 코드 1을 반환합니다.

| 옵션 | 설명 |
|---|---|
| `1` / `2` / `auto` | OS 지정 (1=Rocky, 2=Ubuntu, auto=자동 판별) |
| `-v` | 양호 항목까지 모두 출력 |
| `--ids U-04,U-16` | 지정한 항목만 점검 |
| `--heavy` | 전체 파일 검색 항목(U-15, 23, 25, 26) 포함 |

- 58개 항목의 점검 명령이 파일 안에 모두 들어 있어서, 이 파일 하나만 서버로 보내면 됩니다.
- 항목 스크립트(`code/scripts`)를 고쳤다면 `python3 tools/gen_lite_check.py` 로 다시 생성하세요. 파일을 직접 고치지 마세요.
- 조치, 스냅샷 복구, 가이드 생성은 1, 2번 프로그램에만 있습니다.

## 4. 주기 자동 점검

정한 주기마다 **점검만** 자동으로 실행합니다. 시스템은 바꾸지 않습니다. 스케줄은 systemd timer로 등록하고, systemd가 없으면 cron을 씁니다. 타이머는 매일 정한 시각에 깨어나며, 마지막 점검 후 설정한 주기가 지났을 때만 점검합니다.

```bash
sudo ../isms_run --autocheck-enable 30 --autocheck-time 03:30   # 주기(7/15/30/90일)와 매일 시작 시각
sudo ../isms_run --autocheck-enable 30                          # 터미널에서는 시각을 묻고, 엔터만 치면 02:00
sudo ../isms_run --autocheck-run --force                        # 주기와 상관없이 지금 1회 점검
sudo ../isms_run --autocheck-status                             # 설정, 마지막·다음 점검
sudo ../isms_run --autocheck-history                            # history.txt 출력
sudo ../isms_run --autocheck-list                               # 저장된 결과 목록
sudo ../isms_run --autocheck-show [이름]                        # 결과 보기(기본: 가장 최근, --show-all 은 양호 포함)
sudo ../isms_run --autocheck-fix --fix-scope required --yes     # 가장 최근 결과에서 조치(--ids U-16,U-18 로 항목 지정)
sudo ../isms_run --autocheck-disable                            # 끄기
sudo ../isms_run --autocheck-accept                             # 선택·수동 항목 저장(마지막 저장 시각 확인 → Y/N → 항목 체크)
sudo ../isms_run --autocheck-accept U-05,U-13 --yes             # 항목을 지정해 저장(덮어씀) / --autocheck-accept-show / --autocheck-accept-clear --yes
```

- 터미널 화면은 4번 메뉴, GUI는 처음 화면의 **4. 주기 자동 점검** 에서 주기·시각 설정, 지금 점검, 이력 보기, 결과 열기, 항목 골라 조치를 할 수 있습니다.
- 전체 파일 검색 항목(U-15, 23, 25, 26)도 항상 점검하므로 시간이 걸립니다. 서버가 한가한 시각으로 시작 시각을 정하세요.
- 조치는 자동으로 하지 않습니다. 결과에서 고른 항목만 기존과 같은 흐름(스냅샷 → 조치 → 재점검)으로 실행하며, 로그인 영향 항목은 `--allow-risky` 가 있어야 합니다.
- **선택·수동 항목 저장**: 일부러 바꾸었거나 적용하지 않은 선택(?)·수동(X) 항목을 지금 상태로 저장합니다(필수 O 항목은 불가). 저장한 항목은 저장 당시와 같으면 `양호(저장)`, 기준을 벗어난 값이 새로 생기면 다시 취약으로 표시하고 조치 대상에서 빠집니다. 자동 점검과 직접 점검·조치 모두 같은 저장값을 참고합니다. GUI는 주기 자동 점검 화면의 `선택·수동 항목 저장` 버튼입니다.
- 변경 보고(`report.txt`)는 항목별 상세 없이 **악화 · 개선 · 변동** 만 적습니다. 비교 기준은 가장 최근의 자동 점검, 또는 그 결과에서 실행한 조치 후 상태 중 나중 것입니다.
- 스케줄이 부르는 명령은 `--autocheck-run` 입니다. `isms_run`, `isms_run_gui` 어느 쪽이든 이 옵션을 받습니다.

## 결과물 위치

빌드한 실행 파일(`isms_run`, `isms_run_gui`)과 같은 폴더에 생성됩니다.

| 폴더 | 내용 |
|---|---|
| `isms-report/yy-mm-dd_hh-mm/` | 점검·조치 결과 (JSON 원본, TXT · CSV · Excel 변환) |
| `isms-guid/yy-mm-dd_hh-mm/` | 미해결 항목별 가이드 `U-XX_(제목)_guid.txt` |
| `isms-autocheck/history.txt` | 주기 자동 점검 이력(점검마다 두 줄 요약, 최신이 아래) |
| `isms-autocheck/yy-mm-dd_hh-mm/` | 자동 점검 1회분: `report.txt`(직전 상태와 달라진 항목), `results.json`, `guide/` |

## 지원 OS

| OS | 사용 스크립트 |
|---|---|
| Rocky Linux 9 / 10, CentOS 9 / 10 | 공통 스크립트 `code/scripts/items/` |
| Ubuntu 20 / 22 / 24 / 26 | Ubuntu 전용(`code/scripts/ubuntu/items/`: U-02, 03, 66)을 먼저 쓰고, 나머지는 공통 스크립트(rpm·dpkg 모두 처리) |

- Rocky 9, Ubuntu 24, Ubuntu 26은 실제 VM으로 검증해 **지원 환경**으로, 나머지는 같은 계열이지만 검증 전인 **호환 환경**으로 표시됩니다.
- 목록에 없는 OS(Rocky/CentOS 8, Ubuntu 18, Debian 등)는 점검만 가능합니다. 목록은 `code/os_info.py` 의 `FAMILIES` 에 있습니다.
- Ubuntu 전용 스크립트를 수정하려면 `tools/gen_ubuntu_scripts.py` 를 고친 뒤 다시 실행하세요.

## 폴더 구성

| 경로 | 설명 |
|---|---|
| `build.sh` | CLI 빌드 |
| `build-GUI.py` | GUI 빌드 |
| `isms_lite_check.sh` | 점검 전용 단일 스크립트 |
| `code/` | 프로그램 본체 (`main.py`=CLI, `gui.py`=GUI, `isms/` 엔진, `scripts/` 항목 스크립트, `data/` 항목 정의, `tests/`) |
| `code/docs/SCRIPT_CONTRACT.md` | 항목 스크립트 규약 |
| `tools/` | 개발용 생성기(스크립트·가이드·lite 스크립트), 엑셀 변환, 시험용 취약 VM 생성 스크립트 (실행 파일에는 포함되지 않음) |

## 개발용 테스트

```bash
cd code
pip install -r requirements-dev.txt
python3 -m pytest -q tests
```
