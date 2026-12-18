"""주기 자동 점검 (화면과 무관).

  - 주기(7/15/30/90일)와 스케줄(systemd timer, 없으면 cron) 설정
  - 점검만 한다. 시스템은 바꾸지 않는다. 조치는 사용자가 결과에서 골라서 실행할 때만 한다.
  - 결과: isms-autocheck/history.txt (한눈에 보는 요약, 최신이 아래),
          isms-autocheck/<yy-mm-dd_hh-mm>/{results.json, report.txt(변경 비교), guide/}
  - 비교 기준(baseline): 가장 최근의 '자동 점검' 또는 그 결과에서 실행한 '조치 후' 상태. 둘 중 나중 것.
"""
import json
import os
import shutil
import subprocess
import sys
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path

from . import execenv, guidefiles
from .util import (app_dir, as_user, atomic_write_json, audit, make_run_dir, mask_text, now_iso,
                   sudo_user, write_files)

PERIODS = (7, 15, 30, 90)
DEFAULT_TIME = "02:00"
UNIT = "isms-autocheck"
CONF_FILE, STATE_FILE, BASE_FILE = "autocheck.json", "autocheck_state.json", "autocheck_baseline.json"
MAX_BYTES = 20 * 1024 * 1024
RISKY = {"U-01", "U-02", "U-03", "U-06", "U-08"}
CAT_ORDER = ("REQ", "OPT", "MAN", "GOOD", "NA")
CAT_LABEL = {"REQ": "취약(필수)", "OPT": "취약(선택)", "MAN": "수동점검", "GOOD": "양호", "NA": "해당없음"}
RANK = {"GOOD": 0, "NA": 0, "MANUAL": 1, "ERROR": 1, "VULN": 2}
STATE_KO = {"GOOD": "양호", "VULN": "취약", "MANUAL": "수동점검", "NA": "해당없음", "ERROR": "오류"}


class AutocheckError(ValueError):
    pass


# ------------------------------------------------------------------ 결과 정리
def category(engine, r):
    """GUI 와 같은 분류: 취약(필수)=엑셀 O 항목, 취약(선택)=? 항목, 수동점검=그 밖의 문제 항목."""
    st = r["state"]
    if st in ("GOOD", "NA"):
        return st
    if st == "VULN" and r.get("fixable"):
        shell = ((engine.items.get(r["id"]) or {}).get("excel") or {}).get("shell")
        return "REQ" if shell == "O" else "OPT"
    return "MAN"


def compact(engine, results):
    """저장·표시에 쓰는 가벼운 형태(가이드 본문과 목록은 제외)."""
    rows = []
    for r in results:
        rows.append({"id": r["id"], "title": r["title"], "category": r.get("category", ""),
                     "severity": r["severity"], "type": r["type"], "state": r["state"],
                     "evidence": mask_text(r.get("evidence", "")), "fixable": bool(r.get("fixable")),
                     "cat": category(engine, r), "accepted": bool(r.get("accepted")),
                     "changed": bool(r.get("accepted_changed"))})
    return rows


def cat_text(r):
    """표시용 분류 이름. 저장해 둔 선택·수동 항목이 그대로면 '양호(저장)'."""
    return "양호(저장)" if r.get("accepted") else CAT_LABEL[r["cat"]]


def count_cats(rows):
    c = {k: 0 for k in CAT_ORDER}
    for r in rows:
        c[r["cat"]] += 1
    return c


def vuln_ids(rows):
    return [r["id"] for r in rows if r["cat"] in ("REQ", "OPT")]


# ------------------------------------------------------------------ history.txt
def history_text(when, counts, ids, saved=0, changed=0):
    good = f"양호 {counts['GOOD']}" + (f"(저장 {saved})" if saved else "")
    return (f"[{when:%Y-%m-%d %H:%M}] 취약(필수) {counts['REQ']} · 취약(선택) {counts['OPT']}"
            f" · 수동점검 {counts['MAN']} · {good}"
            + (f" · 저장과 달라짐 {changed}" if changed else "") + "\n"
            f"  취약항목: {', '.join(ids) if ids else '없음'}\n")


def fix_history_text(when, run_name, ok, failed, left):
    return (f"[{when:%Y-%m-%d %H:%M}] 조치({run_name}) 성공 {len(ok)} · 실패 {len(failed)}\n"
            f"  조치항목: {', '.join(ok) if ok else '없음'}"
            + (f"   실패: {', '.join(failed)}" if failed else "") + f"\n  남은 취약항목: {', '.join(left) if left else '없음'}\n")


def append_history(base, text):
    """base/history.txt 맨 아래에 덧붙인다(0600, 링크는 따라가지 않는다)."""
    path = Path(base) / "history.txt"
    with as_user(sudo_user()):
        new = not path.exists()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            if new:
                f.write("# ISMS 자동 점검 이력 (최신 기록이 아래에 쌓입니다)\n")
            f.write(text)
    return path


def read_history(base):
    p = Path(base) / "history.txt"
    if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_BYTES:
        return ""
    return p.read_text(encoding="utf-8", errors="replace")


# ------------------------------------------------------------------ 비교 기준(baseline)
def load_baseline(data_dir):
    p = Path(data_dir) / BASE_FILE
    if not p.is_file():
        return None
    try:
        b = json.loads(p.read_text(encoding="utf-8"))
        return b if isinstance(b.get("states"), dict) else None
    except (OSError, ValueError):
        return None


def save_baseline(data_dir, states, source, label):
    atomic_write_json(Path(data_dir) / BASE_FILE,
                      {"saved": now_iso(), "source": source, "label": label, "states": states})


def compare(prev_states, rows):
    """이전 상태와 달라진 항목만 돌려준다. 방향: 악화(더 나쁨) / 개선 / 변동."""
    out = []
    for r in rows:
        old = prev_states.get(r["id"])
        if old is None or old == r["state"]:
            continue
        a, b = RANK.get(old, 1), RANK.get(r["state"], 1)
        out.append({"id": r["id"], "title": r["title"], "old": old, "new": r["state"], "evidence": r["evidence"],
                    "dir": "악화" if b > a else ("개선" if b < a else "변동")})
    return out


def report_text(stamp, when, host, counts, base, changes, saved=0, changed=0):
    src = {"autocheck": "이전 자동 점검", "fix": "자동 점검 결과에서 실행한 조치 후 상태"}.get((base or {}).get("source"), "")
    lines = [f"ISMS 자동 점검 변경 보고  {stamp}", f"점검 시각: {when:%Y-%m-%d %H:%M}   호스트: {host}",
             "요약: " + " · ".join(f"{CAT_LABEL[k]} {counts[k]}" for k in ("REQ", "OPT", "MAN", "GOOD"))
             + (f" (양호 중 저장한 선택·수동 항목 {saved}개)" if saved else "")
             + (f" · 저장 당시와 달라진 항목 {changed}개" if changed else ""), ""]
    if not base:
        lines.append("비교 기준: 없음 (첫 자동 점검이라 비교할 이전 결과가 없습니다)")
    else:
        lines.append(f"비교 기준: {src} ({base.get('label', '')}, {str(base.get('saved', ''))[:16].replace('T', ' ')})")
        if not changes:
            lines.append("변경 사항: 없음")
        else:
            lines.append(f"변경 사항: {len(changes)}건")
            for c in sorted(changes, key=lambda x: ({"악화": 0, "변동": 1, "개선": 2}[x["dir"]], x["id"])):
                lines.append(f"  [{c['dir']}] {c['id']} {c['title']}: {STATE_KO.get(c['old'], c['old'])} → "
                             f"{STATE_KO.get(c['new'], c['new'])}" + (f"  ({c['evidence'][:60]})" if c["evidence"] else ""))
    lines.append("")
    lines.append("항목별 상세 내용은 이 보고서에 넣지 않습니다. 조치가 필요한 항목의 가이드는 guide/ 폴더를 보세요.")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ 결과 폴더
def autocheck_bases():
    bases = [Path(app_dir()) / "isms-autocheck"]
    u = sudo_user()
    if u:
        bases.append(Path(u[3]) / "isms-autocheck")
    out, seen = [], set()
    for b in bases:
        try:
            key = b.resolve()
        except OSError:
            continue
        if key not in seen:
            seen.add(key)
            out.append(b)
    return out


def run_autocheck(engine, base=None, stamp=None, now=None, ids=None, progress=None, locked=False):
    """점검 → isms-autocheck/<시각>/ 저장 → history.txt 한 줄 추가 → 비교 기준 갱신. 시스템은 바꾸지 않는다.
    locked=True 는 호출자(run_scheduled)가 이미 엔진 잠금을 잡고 있다는 뜻이다."""
    now = now or datetime.now()
    ids = ids or list(engine.order)                    # 전체 파일 검색 항목(U-15,23,25,26)도 항상 포함한다
    with (nullcontext() if locked else engine.exclusive()):      # 조치·복구와 동시에 돌지 않게 한다(EngineBusy)
        results = engine.scan(ids, progress=progress)
    rows = compact(engine, results)
    counts = count_cats(rows)
    d, note = make_run_dir(base or Path(app_dir()) / "isms-autocheck", "isms-autocheck", stamp)
    host = engine.info.get("hostname") or ""
    prev = load_baseline(engine.data_dir)
    changes = compare(prev["states"], rows) if prev else []
    n_saved, n_changed = sum(1 for r in rows if r["accepted"]), sum(1 for r in rows if r["changed"])
    rep = report_text(d.name, now, host, counts, prev, changes, n_saved, n_changed)
    payload = {"schema": 1, "kind": "autocheck", "generated": now.isoformat(timespec="seconds"),
               "host": {k: engine.info.get(k) for k in ("hostname", "os_name", "os_key")},
               "counts": counts, "changes": len(changes), "saved": n_saved, "saved_changed": n_changed, "results": rows}
    write_files(d, {"results.json": json.dumps(payload, ensure_ascii=False, indent=1), "report.txt": rep})
    gdir, gfiles = guidefiles.write_guides_into(results, engine.items, d / "guide")
    hist = append_history(d.parent, history_text(now, counts, vuln_ids(rows), n_saved, n_changed))
    save_baseline(engine.data_dir, {r["id"]: r["state"] for r in rows}, "autocheck", d.name)
    audit(engine.data_dir, "autocheck", run=d.name, vuln=len(vuln_ids(rows)))
    return {"dir": d, "name": d.name, "rows": rows, "counts": counts, "changes": changes, "report": rep,
            "history": hist, "guides": len(gfiles), "note": note, "first": prev is None}


# ------------------------------------------------------------------ 저장된 결과 읽기
def list_runs(bases=None, limit=50):
    runs = []
    for base in (bases if bases is not None else autocheck_bases()):
        base = Path(base)
        if base.is_symlink() or not base.is_dir():
            continue
        try:
            entries = sorted(base.iterdir(), reverse=True)
        except OSError:
            continue
        for d in entries:
            f = d / "results.json"
            if d.is_symlink() or not d.is_dir() or f.is_symlink() or not f.is_file():
                continue
            try:
                head = load_run(d)
            except AutocheckError:
                continue
            runs.append({"name": d.name, "dir": str(d), "generated": head["generated"], "counts": head["counts"],
                         "changes": head.get("changes", 0), "history": str(base / "history.txt")})
    runs.sort(key=lambda r: r["name"], reverse=True)
    return runs[:limit]


def load_run(path):
    """results.json 을 읽어 구조를 검사한다. 파일은 데이터로만 다룬다."""
    p = Path(path)
    p = p / "results.json" if p.is_dir() else p
    try:
        if p.is_symlink() or not p.is_file():
            raise AutocheckError("일반 파일이 아닙니다")
        if p.stat().st_size > MAX_BYTES:
            raise AutocheckError("파일이 너무 큽니다")
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise AutocheckError(f"읽을 수 없습니다: {e}") from e
    rows = d.get("results") if isinstance(d, dict) else None
    need = ("id", "title", "severity", "type", "state", "cat")
    if not isinstance(rows, list) or not all(isinstance(r, dict) and all(k in r for k in need) for r in rows) \
            or not isinstance(d.get("counts"), dict):
        raise AutocheckError("자동 점검 결과 형식이 아닙니다")
    for r in rows:
        r.setdefault("evidence", "")
        r.setdefault("fixable", False)
        r.setdefault("accepted", False)
        r.setdefault("changed", False)
    d.setdefault("generated", "")
    d["dir"] = str(p.parent)
    d["name"] = p.parent.name
    return d


def find_run(name=None, bases=None):
    """이름(폴더명)으로 찾는다. 이름이 없으면 가장 최근 것."""
    runs = list_runs(bases)
    if not runs:
        raise AutocheckError("저장된 자동 점검 결과가 없습니다")
    if not name or name == "latest":
        return load_run(runs[0]["dir"])
    for r in runs:
        if r["name"] == name:
            return load_run(r["dir"])
    raise AutocheckError(f"자동 점검 결과를 찾을 수 없습니다: {name}")


# ------------------------------------------------------------------ 결과에서 선택해 조치
def apply_from_run(engine, run, mode="required", ids=None, groups=None, with_optional=False,
                   allow_risky=False, progress=None, now=None):
    """저장된 자동 점검 결과에서 조치할 항목을 골라 실행한다. 스냅샷·재점검은 기존 흐름 그대로다.
    조치 직전에 항목마다 다시 점검하므로, 그사이 이미 해결된 항목은 건너뛴다."""
    now = now or datetime.now()
    rows = run["results"]
    targets = engine.select_fixes(rows, mode=mode, groups=groups, with_optional=with_optional, ids=ids)
    skipped = []
    if not allow_risky:
        skipped = sorted(RISKY & set(targets))
        targets = [i for i in targets if i not in RISKY]
    if not targets:
        return {"targets": [], "skipped_risky": skipped, "after": [], "sid": None, "rechecks": []}
    after, sid = engine.apply(targets, progress=progress)
    rechecks = engine.recheck(after, rows)
    ok = [r["id"] for r in after if r.get("fix_state") == "FIXED"]
    bad = [r["id"] for r in after if r.get("fix_state") in ("FAILED", "BLOCKED")]
    record_fix(engine, run, after, ok, bad, now)
    return {"targets": targets, "skipped_risky": skipped, "after": after, "sid": sid, "rechecks": rechecks,
            "fixed": ok, "failed": bad}


def record_fix(engine, run, after, ok, bad, now):
    """조치 후 상태를 비교 기준으로 삼고 history.txt 에 한 건 남긴다."""
    base = load_baseline(engine.data_dir)
    states = dict(base["states"]) if base else {r["id"]: r["state"] for r in run["results"]}
    for r in after:
        if r.get("state"):
            states[r["id"]] = r["state"]
    save_baseline(engine.data_dir, states, "fix", run["name"])
    id_cat = {r["id"]: r["cat"] for r in run["results"]}
    left = [i for i, s in states.items() if s == "VULN" and id_cat.get(i, "REQ") in ("REQ", "OPT")]
    left.sort()
    try:
        append_history(Path(run["dir"]).parent, fix_history_text(now, run["name"], ok, bad, left))
    except OSError:
        pass
    audit(engine.data_dir, "autocheck_fix", run=run["name"], fixed=len(ok), failed=len(bad))


# ------------------------------------------------------------------ 주기·스케줄
def load_conf(data_dir):
    p = Path(data_dir) / CONF_FILE
    base = {"enabled": False, "period_days": None, "time": DEFAULT_TIME, "scheduler": None, "selinux": None}
    try:
        base.update(json.loads(p.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass
    return base


def load_state(data_dir):
    try:
        return json.loads((Path(data_dir) / STATE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def clock_rewound(state, today=None):
    """오늘 날짜가 마지막 점검 기록보다 과거이면 그 기록 날짜(시계를 되돌렸거나 기록이 미래인 경우), 아니면 None."""
    today = today or datetime.now().date()
    if not state.get("last_run"):
        return None
    try:
        last = datetime.fromisoformat(state["last_run"]).date()
    except ValueError:
        return None
    return last if today < last else None


def is_due(conf, state, today=None):
    """마지막 점검 날짜로부터 주기(일)가 지났으면 True. 타이머가 하루 한 번 깨우므로 날짜 단위로 센다.
    시계가 마지막 점검보다 과거로 돌아가 있으면(계산하면 음수) 기준을 믿을 수 없으므로 바로 점검한다."""
    today = today or datetime.now().date()
    if not state.get("last_run"):
        return True
    if clock_rewound(state, today):
        return True
    last = datetime.fromisoformat(state["last_run"]).date()
    return (today - last).days >= int(conf.get("period_days") or 0)


def clock_warning_text(last, today):
    return (f"시스템 시계({today.isoformat()})가 마지막 점검 기록({last.isoformat()})보다 과거입니다. "
            "시계가 되돌려졌거나 잘못 설정되었을 수 있습니다. 이번에 바로 점검하고 기준 날짜를 현재로 다시 잡았습니다.")


def next_due(conf, state, today=None):
    if not conf.get("enabled"):
        return None
    if not state.get("last_run"):
        return "다음 타이머 실행 시(첫 점검)"
    if clock_rewound(state, today):
        return "다음 타이머 실행 시(시스템 시계가 마지막 점검 기록보다 과거)"
    from datetime import timedelta
    return (datetime.fromisoformat(state["last_run"]).date() + timedelta(days=int(conf["period_days"]))).isoformat()


def run_scheduled(engine, force=False, now=None, **kw):
    """타이머(하루 1회)가 부르는 진입점. 켜져 있고 주기가 지났을 때만 점검한다. force 는 지금 바로 한 번 실행한다."""
    now = now or datetime.now()
    # 주기 확인 → 점검 → 마지막 실행 기록까지 하나의 잠금으로 묶는다. 잠금을 잡은 뒤에 기록을 읽으므로,
    # 먼저 도는 실행이 끝나기 전에 시작한 두 번째 실행은 EngineBusy 로 멈추거나, 기다렸다면 갱신된 기록을 보고 건너뛴다.
    with engine.exclusive():
        conf, state = load_conf(engine.data_dir), load_state(engine.data_dir)
        rewound = clock_rewound(state, now.date())
        if not force:
            if not conf.get("enabled"):
                return {"status": "disabled"}
            if not is_due(conf, state, now.date()):
                return {"status": "not_due", "next": next_due(conf, state, now.date())}
        res = run_autocheck(engine, now=now, locked=True, **kw)
        atomic_write_json(Path(engine.data_dir) / STATE_FILE,
                          {"last_run": now.isoformat(timespec="seconds"), "last_name": res["name"], "last_dir": str(res["dir"])})
    res["status"] = "ran"
    if rewound:
        res["clock_warning"] = clock_warning_text(rewound, now.date())
        audit(engine.data_dir, "autocheck_clock_rewound", last=rewound.isoformat(), now=now.date().isoformat())
    return res


def _sd_quote(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def parse_time(text):
    """'HH:MM' 을 검사해 'HH:MM' 으로 돌려준다. 비어 있으면 야간 기본값(02:00)."""
    import re
    text = (text or "").strip()
    if not text:
        return DEFAULT_TIME
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", text)
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        raise AutocheckError(f"실행 시각은 HH:MM 형식(예: 02:00)으로 입력하세요: {text}")
    return f"{int(m.group(1)):02d}:{m.group(2)}"


def unit_files(argv, time=DEFAULT_TIME):
    exec_line = " ".join(_sd_quote(a) for a in argv + ["--autocheck-run"])
    service = (f"[Unit]\nDescription=ISMS 주기 자동 점검(점검만 수행, 시스템 변경 없음)\n\n"
               f"[Service]\nType=oneshot\nNice=10\nExecStart={exec_line}\n")
    timer = (f"[Unit]\nDescription=ISMS 주기 자동 점검 타이머(매일 정한 시각에 깨우고 설정한 주기가 지났을 때만 점검)\n\n"
             f"[Timer]\nOnCalendar=*-*-* {time}:00\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n")
    return service, timer


def cron_line(argv, time=DEFAULT_TIME):
    import shlex
    hh, mm = time.split(":")
    return ("# ISMS 주기 자동 점검: 매일 정한 시각에 깨우고 설정한 주기가 지났을 때만 점검합니다\n"
            f"{int(mm)} {int(hh)} * * * root {shlex.join(argv + ['--autocheck-run'])} >/dev/null 2>&1\n")


def _put(path, text, mode=0o644):
    path = Path(path)
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def have_systemd():
    return Path("/run/systemd/system").is_dir() and shutil.which("systemctl") is not None


def enable(data_dir, period, argv, run=subprocess.run, systemd_dir="/etc/systemd/system", cron_dir="/etc/cron.d",
           use_systemd=None, time=None):
    """주기와 실행 시각(HH:MM, 비우면 02:00)을 정하고 스케줄을 등록한다. 등록에 실패하면 설정도 켜지 않는다.
    SELinux 가 켜져 있으면 스케줄러가 도구를 실행할 수 있게 도구 파일 라벨을 먼저 바꾼다(끌 때 되돌린다).
    반환값의 "warnings" 는 저장하지 않는 안내 문구다."""
    if period not in PERIODS:
        raise AutocheckError(f"주기는 {', '.join(map(str, PERIODS))}일 중 하나여야 합니다")
    time = parse_time(time)
    use_systemd = have_systemd() if use_systemd is None else use_systemd
    prev = load_conf(data_dir).get("selinux")
    try:
        record, warns = execenv.prepare(argv, previous=prev, run=run)
    except execenv.ExecEnvError as e:
        raise AutocheckError(f"SELinux 라벨을 준비하지 못해 자동 점검을 켜지 않았습니다: {e}") from e
    warns = warns + execenv.mount_warnings(argv)
    try:
        if use_systemd:
            service, timer = unit_files(argv, time)
            _put(Path(systemd_dir) / f"{UNIT}.service", service)
            _put(Path(systemd_dir) / f"{UNIT}.timer", timer)
            for cmd in (["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", f"{UNIT}.timer"]):
                r = run(cmd, capture_output=True, text=True)
                if r.returncode != 0:
                    raise AutocheckError(f"{' '.join(cmd)} 실패: {(r.stderr or r.stdout or '').strip()}")
            sched = "systemd"
        else:
            _put(Path(cron_dir) / UNIT, cron_line(argv, time))
            sched = "cron"
    except Exception:
        old = {i["path"] for i in (prev or {}).get("items", [])}
        execenv.restore({"items": [i for i in (record or {}).get("items", []) if i["path"] not in old]}, run=run)
        raise
    atomic_write_json(Path(data_dir) / CONF_FILE, {"enabled": True, "period_days": period, "time": time,
                                                  "scheduler": sched, "selinux": record, "set": now_iso()})
    audit(data_dir, "autocheck_enable", period=period, time=time, scheduler=sched)
    if record:
        audit(data_dir, "autocheck_selinux_label", label=record["type"], paths=[i["path"] for i in record["items"]],
              mode=sorted({i["mode"] for i in record["items"]}))
    conf = load_conf(data_dir)
    conf["warnings"] = warns
    return conf


def disable(data_dir, run=subprocess.run, systemd_dir="/etc/systemd/system", cron_dir="/etc/cron.d"):
    conf = load_conf(data_dir)
    if conf.get("scheduler") == "systemd" or (Path(systemd_dir) / f"{UNIT}.timer").exists():
        run(["systemctl", "disable", "--now", f"{UNIT}.timer"], capture_output=True, text=True)
        for n in (f"{UNIT}.service", f"{UNIT}.timer"):
            try:
                (Path(systemd_dir) / n).unlink()
            except FileNotFoundError:
                pass
        run(["systemctl", "daemon-reload"], capture_output=True, text=True)
    try:
        (Path(cron_dir) / UNIT).unlink()
    except FileNotFoundError:
        pass
    errs = execenv.restore(conf.get("selinux"), run=run)           # 켤 때 바꾼 SELinux 라벨을 원래대로
    atomic_write_json(Path(data_dir) / CONF_FILE, {"enabled": False, "period_days": conf.get("period_days"),
                                                  "time": conf.get("time"), "scheduler": None, "selinux": None,
                                                  "set": now_iso()})
    audit(data_dir, "autocheck_disable", selinux_restored=len((conf.get("selinux") or {}).get("items", [])) - len(errs) if conf.get("selinux") else 0)
    out = load_conf(data_dir)
    out["warnings"] = errs
    return out


def status(data_dir):
    conf, state = load_conf(data_dir), load_state(data_dir)
    rec = conf.get("selinux") or {}
    return {"enabled": bool(conf.get("enabled")), "period_days": conf.get("period_days"), "time": conf.get("time") or DEFAULT_TIME,
            "scheduler": conf.get("scheduler"), "last_run": state.get("last_run"), "last_name": state.get("last_name"),
            "next": next_due(conf, state), "selinux_mode": execenv.selinux_mode(),
            "clock_warning": (clock_warning_text(r, datetime.now().date()) if (r := clock_rewound(state)) else None),
            "labeled": [i["path"] for i in rec.get("items", [])]}


def denials(run=subprocess.run):
    """오늘 기록된, 이 도구와 관련된 SELinux 거부(AVC). 자동 점검이 안 돌 때 원인을 찾는 데 쓴다."""
    names = ["isms"] + ([Path(sys.executable).name] if getattr(sys, "frozen", False) else [])
    return execenv.recent_denials(names, run=run)


def exec_argv(data_dir, default_data="/var/lib/isms-tool", main_file=None):
    """스케줄이 호출할 명령. 실행 파일(PyInstaller)이면 그것, 소스면 파이썬 + main.py 의 절대 경로."""
    import sys
    base = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, str(Path(main_file).resolve())]
    if str(data_dir) != default_data:
        base += ["--data-dir", str(data_dir)]
    return base
