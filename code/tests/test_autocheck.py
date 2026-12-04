import os
import subprocess
import sys
import textwrap
from datetime import datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from isms import autocheck as ac                      # noqa: E402
from isms.engine import EngineBusy                    # noqa: E402
from test_engine import env, INFO, mk_item            # noqa: E402,F401  (가짜 스크립트로 만든 엔진 픽스처를 재사용)

T0 = datetime(2026, 12, 4, 3, 30)


def prep(env):
    eng, items, scripts, target, tmp = env
    eng.items["F-01"]["excel"] = {"shell": "O"}      # 취약(필수)
    eng.items["F-02"]["excel"] = {"shell": "?"}      # 취약(선택)
    return eng, scripts, target, tmp


def run_once(eng, tmp, now, stamp):
    return ac.run_autocheck(eng, base=tmp / "isms-autocheck", stamp=stamp, now=now,
                            ids=["F-01", "F-02", "F-03", "G-01"])


def test_run_writes_history_report_guide_and_baseline(env):
    eng, scripts, target, tmp = prep(env)
    res = run_once(eng, tmp, T0, "26-12-04_03-30")
    d = res["dir"]
    assert d == tmp / "isms-autocheck" / "26-12-04_03-30"
    assert (d / "results.json").is_file() and (d / "report.txt").is_file()
    assert (d / "guide").is_dir() and any(p.name.startswith("F-01") for p in (d / "guide").iterdir())
    hist = (tmp / "isms-autocheck" / "history.txt").read_text(encoding="utf-8")
    assert "[2026-12-04 03:30] 취약(필수) 1 · 취약(선택) 1 · 수동점검 1 · 양호 1" in hist
    assert "취약항목: F-01, F-02" in hist
    assert res["first"] and "비교 기준: 없음" in res["report"]
    # 보고서는 항목별 내용 없이 변경만 적는다
    assert "근거" not in res["report"] and "F-03" not in res["report"]
    assert ac.load_baseline(eng.data_dir)["source"] == "autocheck"
    assert os.stat(d / "results.json").st_mode & 0o077 == 0


def test_second_run_reports_only_changes(env):
    eng, scripts, target, tmp = prep(env)
    run_once(eng, tmp, T0, "26-12-04_03-30")
    os.chmod(target, 0o644)                           # F-01 은 양호로 바뀐다
    res = run_once(eng, tmp, T0 + timedelta(days=7), "26-12-11_03-30")
    assert [(c["id"], c["dir"]) for c in res["changes"]] == [("F-01", "개선")]
    assert "변경 사항: 1건" in res["report"] and "[개선] F-01" in res["report"] and "양호" in res["report"]
    hist = (tmp / "isms-autocheck" / "history.txt").read_text(encoding="utf-8")
    assert hist.count("취약(필수)") == 2 and hist.startswith("# ISMS 자동 점검 이력")
    # 변화가 없으면 '없음'
    res3 = run_once(eng, tmp, T0 + timedelta(days=14), "26-12-18_03-30")
    assert "변경 사항: 없음" in res3["report"]


def test_worsening_is_flagged_first(env):
    eng, scripts, target, tmp = prep(env)
    os.chmod(target, 0o644)
    run_once(eng, tmp, T0, "a")
    os.chmod(target, 0o666)                           # 다시 취약
    res = run_once(eng, tmp, T0 + timedelta(days=7), "b")
    assert res["changes"][0]["dir"] == "악화" and "[악화] F-01" in res["report"]


def test_list_and_load_run_validate(env, tmp_path):
    eng, scripts, target, tmp = prep(env)
    run_once(eng, tmp, T0, "26-12-04_03-30")
    runs = ac.list_runs([tmp / "isms-autocheck"])
    assert [r["name"] for r in runs] == ["26-12-04_03-30"] and runs[0]["counts"]["REQ"] == 1
    assert ac.find_run(None, [tmp / "isms-autocheck"])["name"] == "26-12-04_03-30"
    with pytest.raises(ac.AutocheckError):
        ac.find_run("없는결과", [tmp / "isms-autocheck"])
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "results.json").write_text('{"results": [{"id": "x"}], "counts": {}}')
    with pytest.raises(ac.AutocheckError):
        ac.load_run(bad)
    link = tmp_path / "lnk"
    link.mkdir()
    os.symlink(tmp / "isms-autocheck" / "26-12-04_03-30" / "results.json", link / "results.json")
    with pytest.raises(ac.AutocheckError):
        ac.load_run(link)


def test_apply_from_run_fixes_updates_baseline_and_history(env):
    eng, scripts, target, tmp = prep(env)
    res = run_once(eng, tmp, T0, "26-12-04_03-30")
    run = ac.load_run(res["dir"])
    out = ac.apply_from_run(eng, run, mode="required", now=T0 + timedelta(hours=1))
    assert out["targets"] == ["F-01"] and out["fixed"] == ["F-01"] and out["sid"]
    assert all(x["ok"] for x in out["rechecks"])
    assert oct(os.stat(target).st_mode & 0o777) == "0o644"
    base = ac.load_baseline(eng.data_dir)
    assert base["source"] == "fix" and base["states"]["F-01"] == "GOOD"
    hist = (tmp / "isms-autocheck" / "history.txt").read_text(encoding="utf-8")
    assert "조치(26-12-04_03-30) 성공 1 · 실패 0" in hist and "조치항목: F-01" in hist
    # 다음 자동 점검은 조치 후 상태와 비교한다 → 변화 없음, 기준 문구가 '조치 후'
    res2 = run_once(eng, tmp, T0 + timedelta(days=7), "26-12-11_03-30")
    assert res2["changes"] == []


def test_fix_failure_is_rolled_back_and_reported(env):
    eng, scripts, target, tmp = prep(env)
    eng.items["F-02"]["excel"] = {"shell": "O"}
    res = run_once(eng, tmp, T0, "x")
    out = ac.apply_from_run(eng, ac.load_run(res["dir"]), mode="ids", ids=["F-02"], now=T0)
    assert out["failed"] == ["F-02"] and out["fixed"] == []
    assert "original" in target.read_text()           # 자동 원복


def test_risky_items_need_allow_risky(env):
    eng, scripts, target, tmp = prep(env)
    mark = tmp / "u03.mark"
    (scripts / "items" / "U-03.sh").write_text(textwrap.dedent(f'''
        case "$1" in check) [ -f {mark} ] && echo "GOOD|ok" || echo "VULN|x";; apply) touch {mark}; echo "GOOD|fixed";; esac'''))
    eng.items["U-03"] = mk_item("U-03", excel={"shell": "O"})
    eng.order.append("U-03")
    res = ac.run_autocheck(eng, base=tmp / "isms-autocheck", stamp="r", now=T0, ids=["U-03"])
    out = ac.apply_from_run(eng, ac.load_run(res["dir"]), mode="required", now=T0)
    assert out["targets"] == [] and out["skipped_risky"] == ["U-03"]
    out2 = ac.apply_from_run(eng, ac.load_run(res["dir"]), mode="required", allow_risky=True, now=T0)
    assert out2["fixed"] == ["U-03"] and mark.exists()


def test_busy_engine_skips_autocheck(env):
    eng, scripts, target, tmp = prep(env)
    with eng.exclusive():
        with pytest.raises(EngineBusy):
            run_once(eng, tmp, T0, "busy")
    assert not (tmp / "isms-autocheck").exists()


def test_due_logic_and_scheduled_entry(env, monkeypatch):
    eng, scripts, target, tmp = prep(env)
    assert ac.run_scheduled(eng, now=T0)["status"] == "disabled"
    calls = []
    ac.enable(eng.data_dir, 7, ["/usr/bin/isms"], run=lambda *a, **k: calls.append(a[0]) or subprocess.CompletedProcess(a[0], 0, "", ""),
              systemd_dir=tmp / "sd", cron_dir=tmp / "cron", use_systemd=True) if (tmp / "sd").mkdir() is None else None
    monkeypatch.setattr(ac, "run_autocheck", lambda engine, now=None, **kw: {"name": "n", "dir": tmp, "counts": {}, "changes": [], "status": ""})
    assert ac.run_scheduled(eng, now=T0)["status"] == "ran"                      # 첫 실행은 바로
    assert ac.run_scheduled(eng, now=T0 + timedelta(days=6, hours=20))["status"] == "not_due"
    assert ac.run_scheduled(eng, now=T0 + timedelta(days=7))["status"] == "ran"
    assert ac.run_scheduled(eng, now=T0 + timedelta(days=8), force=True)["status"] == "ran"
    assert ac.status(eng.data_dir)["period_days"] == 7


def test_enable_systemd_writes_units_and_disable_removes(tmp_path):
    cmds = []
    run = lambda c, **k: cmds.append(c) or subprocess.CompletedProcess(c, 0, "", "")      # noqa: E731
    sd, cron, data = tmp_path / "sd", tmp_path / "cron", tmp_path / "data"
    sd.mkdir(), cron.mkdir(), data.mkdir()
    conf = ac.enable(data, 30, ["/usr/bin/python3", "/opt/my tool/main.py"], run=run, systemd_dir=sd, cron_dir=cron, use_systemd=True)
    assert conf["enabled"] and conf["period_days"] == 30 and conf["scheduler"] == "systemd"
    svc = (sd / "isms-autocheck.service").read_text()
    assert 'ExecStart="/usr/bin/python3" "/opt/my tool/main.py" "--autocheck-run"' in svc
    tim = (sd / "isms-autocheck.timer").read_text()
    assert "OnCalendar=*-*-* 02:00:00" in tim and "Persistent=true" in tim
    assert ["systemctl", "enable", "--now", "isms-autocheck.timer"] in cmds
    conf = ac.disable(data, run=run, systemd_dir=sd, cron_dir=cron)
    assert not conf["enabled"] and not (sd / "isms-autocheck.timer").exists()


def test_enable_cron_fallback_and_validation(tmp_path):
    sd, cron, data = tmp_path / "sd", tmp_path / "cron", tmp_path / "data"
    cron.mkdir(), data.mkdir()
    ac.enable(data, 90, ["/x/isms tool"], systemd_dir=sd, cron_dir=cron, use_systemd=False)
    line = (cron / "isms-autocheck").read_text()
    assert "0 2 * * * root '/x/isms tool' --autocheck-run" in line
    with pytest.raises(ac.AutocheckError):
        ac.enable(data, 10, ["x"], systemd_dir=sd, cron_dir=cron, use_systemd=False)
    assert ac.load_conf(data)["period_days"] == 90


def test_enable_failure_leaves_setting_off(tmp_path):
    sd, data = tmp_path / "sd", tmp_path / "data"
    sd.mkdir(), data.mkdir()
    bad = lambda c, **k: subprocess.CompletedProcess(c, 1, "", "denied")                  # noqa: E731
    with pytest.raises(ac.AutocheckError):
        ac.enable(data, 7, ["x"], run=bad, systemd_dir=sd, cron_dir=tmp_path, use_systemd=True)
    assert not ac.load_conf(data)["enabled"]


def test_time_default_custom_and_invalid(tmp_path):
    sd, cron, data = tmp_path / "sd", tmp_path / "cron", tmp_path / "data"
    sd.mkdir(), cron.mkdir(), data.mkdir()
    ok = lambda c, **k: subprocess.CompletedProcess(c, 0, "", "")                          # noqa: E731
    assert ac.parse_time("") == "02:00" and ac.parse_time(None) == "02:00" and ac.parse_time(" 4:05 ") == "04:05"
    for bad in ("25:00", "12:60", "2시", "0200", "12:5"):
        with pytest.raises(ac.AutocheckError):
            ac.parse_time(bad)
    conf = ac.enable(data, 15, ["x"], run=ok, systemd_dir=sd, cron_dir=cron, use_systemd=True, time="23:45")
    assert conf["time"] == "23:45" and "OnCalendar=*-*-* 23:45:00" in (sd / "isms-autocheck.timer").read_text()
    assert ac.status(data)["time"] == "23:45"
    conf = ac.enable(data, 15, ["x"], run=ok, systemd_dir=sd, cron_dir=cron, use_systemd=True, time="")      # 비우면 야간 02:00
    assert conf["time"] == "02:00"
    with pytest.raises(ac.AutocheckError):
        ac.enable(data, 15, ["x"], run=ok, systemd_dir=sd, cron_dir=cron, use_systemd=True, time="99:99")
    ac.enable(data, 7, ["x"], systemd_dir=sd, cron_dir=cron, use_systemd=False, time="05:30")
    assert "30 5 * * * root" in (cron / "isms-autocheck").read_text()


def test_autocheck_includes_heavy_items(env):
    eng, scripts, target, tmp = prep(env)
    eng.items["F-03"]["heavy"] = True
    res = ac.run_autocheck(eng, base=tmp / "isms-autocheck", stamp="h", now=T0)
    assert "F-03" in {r["id"] for r in res["rows"]}
