# ISMS 점검·조치 도구 (주통2026 Unix 서버)

Python 엔진 + 체크박스 TUI + 항목별 쉘 스크립트로 구성된 점검·조치 자동화 도구.

```
main.py ─ isms/engine.py ─ runner.py ─ scripts/items/U-xx.sh   (점검·조치, 계약: docs/SCRIPT_CONTRACT.md)
   │          ├ snapshot.py   조치 전 날짜별 스냅샷 / 복구
   │          ├ guide.py      조치 권고 가이드 생성
   │          └ report.py     JSON·HTML·TXT·CSV·XLSX 출력
   ├ accepted.py   선택(?)·수동(X) 항목 저장(저장 당시와 같으면 양호(저장), 달라지면 다시 취약)
   ├ autocheck.py  주기 자동 점검(스케줄 등록, isms-autocheck 저장, history.txt, 이전 상태와 비교, 결과에서 조치)
   ├ execenv.py    스케줄러가 도구를 실행할 수 있게 SELinux 라벨(bin_t)·noexec 마운트 확인(Rocky/RHEL)
   └ tui.py (questionary + rich)
os_info.py + scripts/detect_os.sh   실행 시작 시 OS 판별 → 지원 수준·조치 허용 여부 결정
```

## 실행
```
sudo python3 main.py                                   # 대화형 TUI
sudo python3 main.py --scan-only --severity 상 --format html,json --scope vuln
sudo python3 main.py --fix --ids U-16,U-18 --yes       # 비대화형 조치(U-01,02,03,06은 --allow-risky 필요). --ids 로 지정한 항목은 선택(?) 항목도 조치
sudo python3 main.py --list-snapshots
sudo python3 main.py --restore 20261113-101500 --yes
sudo python3 main.py --autocheck-enable 30 --autocheck-time 02:00   # 7/15/30/90일 주기, 매일 시작 시각(비우면 02:00). 점검만(systemd timer 또는 cron)
sudo python3 main.py --autocheck-run --force           # 지금 바로 1회 (스케줄이 부르는 명령은 --autocheck-run)
sudo python3 main.py --autocheck-accept [U-05,U-13 --yes]   # 선택·수동 항목 저장 / --autocheck-accept-show / --autocheck-accept-clear --yes
sudo python3 main.py --autocheck-show / --autocheck-history / --autocheck-fix --fix-scope required --yes
```
데이터(스냅샷, 감사 로그, 리포트)는 `/var/lib/isms-tool`(0700)에 저장된다. `--data-dir` 로 변경.

## 항목 정의 만들기
`python3 ../tools/xlsx_to_items.py <가이드 엑셀>` → `data/items.json`. 이후 항목별로 `touches.files`, `guide` 블록을 채운다.

## 안전장치
- 지원 OS(`rocky9`, `ubuntu24`, `ubuntu26`)가 아니면 점검만 허용. 항목별 `fix_supported_os` 에 있는 OS 에서만 조치.
- 조치 직전 재점검 → 취약일 때만 조치 → 스냅샷 → 항목마다 (직전 상태 임시 저장 → 조치 → 재점검). 실패하면 그 항목이 바꾼 파일·서비스만 직전 상태로 자동 원복(앞 항목의 성공한 수정은 유지).
- 스크립트 경로 신뢰 검사(root 소유, 그룹/기타 쓰기 불가, 심볼릭 링크 불가). 개발 중에만 `ISMS_ALLOW_UNTRUSTED=1`.
- 결과 파일 0600, 덮어쓰기 없음, 민감 값 마스킹, HTML 이스케이프, CSV/XLSX 수식 주입 방지.

## 테스트 / 빌드
```
pip install -r requirements-dev.txt && python3 -m pytest tests -q
bash build.sh     # Rocky 9 에서 일반 계정으로 실행 → 도구 폴더 옆에 isms_run 생성. 실행: sudo ./isms_run
```
