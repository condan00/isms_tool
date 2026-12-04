import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from isms import accepted, autocheck as ac            # noqa: E402
from isms.engine import Engine                        # noqa: E402
from isms.messages import state_text                  # noqa: E402
from test_engine import env, INFO                     # noqa: E402,F401
from test_autocheck import T0                         # noqa: E402


def prep(env):
    eng, items, scripts, target, tmp = env
    eng.items["F-01"]["excel"] = {"shell": "O"}      # 필수: 저장할 수 없다
    eng.items["F-02"]["excel"] = {"shell": "?"}      # 선택
    eng.items["F-05"]["excel"] = {"shell": "X"}      # 수동
    return eng, target, tmp


def test_only_optional_and_manual_are_eligible(env):
    eng, target, tmp = prep(env)
    ids = accepted.eligible_ids(eng)
    assert "F-01" not in ids and {"F-02", "F-05"} <= set(ids)
    saved, skipped = eng.save_accepted(["F-01", "F-02", "F-03", "F-05"])
    assert saved == ["F-02", "F-05"] and set(skipped) == {"F-01", "F-03"}       # 필수·양호 항목은 저장 안 됨
    assert accepted.kind_of(eng, "F-02") == "선택" and accepted.kind_of(eng, "F-05") == "수동"


def test_unchanged_saved_item_becomes_good_and_change_turns_vuln(env):
    eng, target, tmp = prep(env)
    assert eng.check_one("F-02")["state"] == "VULN"
    eng.save_accepted(["F-02", "F-05"])
    r = eng.check_one("F-02")
    assert r["state"] == "GOOD" and r["accepted"] and r["raw_state"] == "VULN"
    assert state_text(r) == "양호(저장)"
    assert eng.check_one("F-05")["state"] == "GOOD"                                # 수동 항목도 같다
    assert eng.check_one("F-02", use_accepted=False)["state"] == "VULN"            # 저장을 무시하면 실제 상태
    target.write_text("changed after save\n")                                      # 기준을 벗어난 설정이 새로 생김
    r = eng.check_one("F-02")
    assert r["state"] == "VULN" and r["accepted_changed"] and r["evidence"].startswith("저장 당시와 달라짐")
    assert not r.get("accepted")


def test_saved_file_is_reloaded_by_a_new_engine_and_cleared(env):
    eng, target, tmp = prep(env)
    eng.save_accepted(["F-02"])
    eng2 = Engine(eng.scripts_dir, eng.data_dir, INFO, list(eng.items.values()), strict_trust=False)
    assert eng2.check_one("F-02")["state"] == "GOOD"
    assert accepted.when_text(eng2.accepted()["saved"]) != "기록 없음"
    eng2.clear_accepted()
    assert eng2.check_one("F-02")["state"] == "VULN" and not (eng.data_dir / accepted.FILE).exists()


def test_apply_skips_saved_items_but_fixes_others(env):
    eng, target, tmp = prep(env)
    eng.save_accepted(["F-02"])
    out, sid = eng.apply(["F-01", "F-02"])
    m = {r["id"]: r for r in out}
    assert m["F-02"]["fix_state"] == "SKIP" and "저장" in m["F-02"]["fix_note"]
    assert m["F-01"]["fix_state"] == "FIXED"


def test_candidates_show_real_state_and_checked_mark(env):
    eng, target, tmp = prep(env)
    eng.save_accepted(["F-02"])
    c = {x["id"]: x for x in accepted.candidates(eng)}
    assert c["F-02"]["checked"] and c["F-02"]["kind"] == "선택" and c["F-02"]["state"] == "VULN"
    assert not c["F-05"]["checked"] and "F-01" not in c and "F-03" not in c


def test_autocheck_counts_saved_as_good_and_reports_change(env):
    eng, target, tmp = prep(env)
    eng.save_accepted(["F-02"])
    base = tmp / "isms-autocheck"
    r1 = ac.run_autocheck(eng, base=base, stamp="a", now=T0, ids=["F-01", "F-02", "F-03"])
    assert r1["counts"]["OPT"] == 0 and r1["counts"]["GOOD"] == 2
    row = {x["id"]: x for x in r1["rows"]}["F-02"]
    assert row["accepted"] and ac.cat_text(row) == "양호(저장)"
    hist = (base / "history.txt").read_text(encoding="utf-8")
    assert "양호 2(저장 1)" in hist and "취약항목: F-01" in hist
    target.write_text("changed after save\n")
    r2 = ac.run_autocheck(eng, base=base, stamp="b", now=T0, ids=["F-01", "F-02", "F-03"])
    ch = {c["id"]: c for c in r2["changes"]}
    assert ch["F-02"]["dir"] == "악화" and r2["rows"][1]["changed"]
    assert "저장 당시와 달라진 항목 1개" in r2["report"]
    assert "저장과 달라짐 1" in (base / "history.txt").read_text(encoding="utf-8")
