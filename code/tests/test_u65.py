"""U-65(NTP) 조치 실패 사유가 구분되어 보고되는지 확인한다(가짜 systemctl 사용)."""
import subprocess
import textwrap
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "items" / "U-65.sh"


def fake_systemctl(tmp_path, unit, enable_ok):
    """unit 하나만 설치된 시스템. enable --now 가 성공하면 동작 중이 된다."""
    state = tmp_path / "active"
    fb = tmp_path / "bin"
    fb.mkdir()
    sc = fb / "systemctl"
    sc.write_text(textwrap.dedent(f"""\
        #!/bin/bash
        case "$1" in
          list-unit-files) [ "$2" = "{unit}" ] && echo "{unit} enabled enabled";;
          is-active) [ -e {state} ] && echo active || echo inactive; [ -e {state} ];;
          is-enabled) echo enabled;;
          enable) {"touch " + str(state) + "; exit 0" if enable_ok else "echo 'Failed to enable unit: Unit file is masked.' >&2; exit 1"};;
        esac"""))
    sc.chmod(0o755)
    return fb


def run_apply(tmp_path, fb, server_line=None):
    """스크립트 복사본의 /etc, /run 경로를 빈 임시 폴더로 바꿔 실행한다(이 시스템의 NTP 설정에 영향받지 않게)."""
    root = tmp_path / "root"
    (root / "etc" / "chrony").mkdir(parents=True)
    if server_line:
        (root / "etc" / "chrony" / "chrony.conf").write_text(server_line + "\n")
    text = SCRIPT.read_text(encoding="utf-8").replace("/etc/", f"{root}/etc/").replace("/run/", f"{root}/run/")
    sh = tmp_path / "U-65.sh"
    sh.write_text(text)
    env = {"PATH": f"{fb}:/usr/bin:/bin", "LC_ALL": "C"}
    r = subprocess.run(["bash", str(sh), "apply"], capture_output=True, text=True, env=env, timeout=60)
    return r.returncode, r.stdout.strip().splitlines()[-1]


def test_apply_reports_start_failure_not_missing_server_config(tmp_path):
    rc, line = run_apply(tmp_path, fake_systemctl(tmp_path, "chronyd.service", enable_ok=False))
    assert rc == 1 and line.startswith("ERROR|")
    assert "시작하지 못함" in line and "chronyd.service" in line
    assert "Unit file is masked" in line                       # 실제 실패 사유를 함께 알려 준다
    assert "서버 설정이 없어" not in line                       # 서비스가 안 켜졌는데 서버 설정 탓으로 말하지 않는다


def test_apply_reports_missing_server_config_when_service_is_running(tmp_path):
    rc, line = run_apply(tmp_path, fake_systemctl(tmp_path, "chronyd.service", enable_ok=True))
    assert rc == 1 and line.startswith("ERROR|")
    assert "서버(server/pool) 설정이 없어" in line and "시작하지 못함" not in line


def test_apply_succeeds_when_service_runs_and_server_is_configured(tmp_path):
    rc, line = run_apply(tmp_path, fake_systemctl(tmp_path, "chronyd.service", enable_ok=True), "pool 2.pool.ntp.org iburst")
    assert rc == 0 and line.startswith("GOOD|조치 완료") and "서버 설정 1건" in line


def test_apply_succeeds_for_timesyncd_without_server_lines(tmp_path):
    rc, line = run_apply(tmp_path, fake_systemctl(tmp_path, "systemd-timesyncd.service", enable_ok=True))
    assert rc == 0 and line.startswith("GOOD|조치 완료")
