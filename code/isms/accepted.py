"""선택(?)·수동 항목 저장 (화면과 무관).

사용자가 일부러 바꾸었거나 적용하지 않기로 한 항목(선택 ? 와 수동 X 항목)을 '그 시점의 점검 결과' 그대로 저장해 둔다.
  - 이후 점검에서 저장 당시와 같은 결과이면 → 양호(저장)
  - 저장 당시와 달라졌으면(기준을 벗어난 설정이 새로 생김) → 원래 판정(취약 등)으로 다시 표시
  - 필수(O) 항목은 저장할 수 없다. 반드시 기준을 지켜야 하는 항목이기 때문이다.
저장 위치: <data_dir>/accepted.json (root 전용 폴더). 판정 비교는 점검 결과의 해시만 쓰므로 비밀값이 남지 않는다.
"""
import hashlib
import json
from pathlib import Path

from .util import atomic_write_json, now_iso

FILE = "accepted.json"
SAVABLE = ("VULN", "MANUAL")          # 이 판정일 때만 '저장된 항목' 으로 인정한다


class AcceptedError(ValueError):
    pass


def shell_of(item):
    return ((item or {}).get("excel") or {}).get("shell")


def eligible_ids(engine):
    """저장할 수 있는 항목: 엑셀 '쉘스크립트 가능' 이 O 가 아닌 항목(선택 ? + 수동 X)."""
    return [i for i in engine.order if shell_of(engine.items[i]) != "O"]


def kind_of(engine, iid):
    """'선택' 또는 '수동' (표시용)."""
    return "선택" if shell_of(engine.items[iid]) == "?" else "수동"


def fingerprint(state, evidence, detail):
    body = json.dumps([state, evidence or "", sorted(str(x) for x in (detail or []))], ensure_ascii=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def load(data_dir):
    p = Path(data_dir) / FILE
    if p.is_symlink() or not p.is_file():
        return None
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d.get("items"), dict) else None
    except (OSError, ValueError):
        return None


def save(data_dir, entries):
    """entries: {id: {"fp", "state", "title"}} 전체를 덮어쓴다. 저장 시각을 돌려준다."""
    saved = now_iso()
    atomic_write_json(Path(data_dir) / FILE, {"saved": saved, "items": entries})
    return saved


def clear(data_dir):
    p = Path(data_dir) / FILE
    if p.is_file() and not p.is_symlink():
        p.unlink()


def entry_from_result(engine, iid):
    """지금 상태를 저장용으로 만든다. 저장할 수 없는 상태면 None."""
    it = engine.items[iid]
    from .runner import run_item
    run = run_item(it, "check", engine.info, engine.scripts_dir, engine.strict)
    if run["state"] not in SAVABLE:
        return None
    return {"fp": fingerprint(run["state"], run["evidence"], run["detail"]), "state": run["state"], "title": it["title"]}


def verdict(entry, state, evidence, detail):
    """저장된 항목(entry)과 이번 점검을 비교한다. 'same' / 'changed' / None(저장 대상 아님)."""
    if not entry or state not in SAVABLE:
        return None
    return "same" if entry.get("fp") == fingerprint(state, evidence, detail) else "changed"


def when_text(saved):
    return str(saved or "")[:16].replace("T", " ") or "기록 없음"


def candidates(engine, progress=None):
    """저장 화면에 보여 줄 후보: 선택·수동 항목 중 지금 취약/수동점검인 것. 저장해 둔 항목 표시(checked)를 함께 돌려준다.
    점검은 읽기 전용이며 저장 여부와 상관없이 실제 상태를 본다."""
    ids = eligible_ids(engine)
    saved = (engine.accepted() or {}).get("items", {})
    out = []
    for n, iid in enumerate(ids, 1):
        if progress:
            progress(n, len(ids), iid)
        r = engine.check_one(iid, use_accepted=False)
        if r["state"] in SAVABLE:
            out.append({"id": iid, "title": r["title"], "kind": kind_of(engine, iid), "state": r["state"],
                        "evidence": r.get("evidence", ""), "checked": iid in saved})
    return out
