#!/usr/bin/env python3
"""ISMS 점검·조치 도구 진입점.

대화형:   sudo ./isms_tool
자동화:   sudo ./isms_tool --scan-only --severity 상 --format html,json --scope vuln
          sudo ./isms_tool --fix --ids U-16,U-18 --yes
복구:     sudo ./isms_tool --list-snapshots / --restore 20261113-101500 --yes
자동 점검: sudo ./isms_tool --autocheck-enable 30      # 7/15/30/90일 주기로 점검만 자동 실행(조치는 하지 않음)
          sudo ./isms_tool --autocheck-status / --autocheck-history / --autocheck-show / --autocheck-run --force
          sudo ./isms_tool --autocheck-fix --fix-scope required --yes   # 가장 최근 자동 점검 결과에서 조치
"""
import argparse
import os
import sys
from pathlib import Path

import os_info
from isms import messages
from isms.engine import Engine, EngineBusy
from isms.items import load_items, filter_items, ItemError
from isms import guidefiles
from isms.report import REPORTERS, build_report, save_run, SCOPES
from isms.runner import script_path
from isms.util import default_report_dir
from isms import accepted, autocheck

RISKY = {"U-01", "U-02", "U-03", "U-06", "U-08"}
DEFAULT_DATA = "/var/lib/isms-tool"


DEFAULT_FORMATS = "json,txt"

def parse_args(argv):
    p = argparse.ArgumentParser(prog="isms_tool", description="ISMS(주통2026 Unix) 점검·조치 도구")
    p.add_argument("--scan-only", action="store_true", help="점검만 수행(시스템 변경 없음)")
    p.add_argument("--fix", action="store_true", help="점검 후 조치 (비대화형은 --yes 필요)")
    p.add_argument("--yes", action="store_true", help="확인 질문에 자동으로 예")
    p.add_argument("--allow-risky", action="store_true", help="로그인에 영향을 줄 수 있는 항목(U-01,02,03,06,08)도 비대화형으로 조치")
    p.add_argument("--severity", help="중요도 필터. 예: 상 / 상중")
    p.add_argument("--category", action="append", help="분류 필터(여러 번 지정 가능)")
    p.add_argument("--ids", help="항목 코드 목록. 예: U-01,U-16")
    p.add_argument("--include-heavy", action="store_true", help="전체 파일 검색 항목 포함")
    p.add_argument("--format", default="", help="출력 형식(쉼표 구분): " + ",".join(REPORTERS) + f" (기본: {DEFAULT_FORMATS})")
    p.add_argument("--scope", default="all", choices=SCOPES, help="출력 범위: vuln(취약·수동점검) / good(성공) / all")
    p.add_argument("--fix-scope", default="required", choices=("required", "all", "groups"),
                   help="조치 범위: required(엑셀 O 항목만, 기본) / all(O+?) / groups(--fix-groups 로 지정). --ids 를 주면 지정한 항목만 조치")
    p.add_argument("--fix-groups", default="", help="분류(file,config,service). --fix-scope groups 와 함께 사용")
    p.add_argument("--with-optional", action="store_true", help="--fix-scope groups 에서 ? 항목도 조치")
    p.add_argument("--out", help="리포트 저장 기본 폴더(기본: isms 폴더 옆 isms-report). 안에 yy-mm-dd_hh-mm 폴더가 생깁니다")
    g = p.add_argument_group("주기 자동 점검(점검만 수행)")
    g.add_argument("--autocheck-enable", type=int, metavar="DAYS", choices=autocheck.PERIODS,
                   help="주기를 정하고 스케줄 등록: " + "/".join(map(str, autocheck.PERIODS)) + "일")
    g.add_argument("--autocheck-time", metavar="HH:MM", help="--autocheck-enable 과 함께: 매일 점검을 시작할 시각(비우면 02:00). 터미널에서 시각 없이 켜면 물어봅니다")
    g.add_argument("--autocheck-disable", action="store_true", help="자동 점검 스케줄 해제")
    g.add_argument("--autocheck-status", action="store_true", help="설정과 마지막 실행 확인")
    g.add_argument("--autocheck-run", action="store_true", help="스케줄이 부르는 실행(주기가 지났을 때만 점검). --force 면 지금 바로")
    g.add_argument("--force", action="store_true", help="--autocheck-run 을 주기와 상관없이 지금 실행")
    g.add_argument("--autocheck-history", action="store_true", help="isms-autocheck/history.txt 출력")
    g.add_argument("--autocheck-list", action="store_true", help="저장된 자동 점검 결과 목록")
    g.add_argument("--autocheck-show", nargs="?", const="latest", metavar="NAME", help="자동 점검 결과 보기(기본: 가장 최근)")
    g.add_argument("--autocheck-accept", nargs="?", const="", metavar="IDS",
                   help="선택(?)·수동(X) 항목 저장. 항목 코드를 주면 그 항목을 지금 상태로 저장(--yes 필요), 없으면 터미널에서 고르기")
    g.add_argument("--autocheck-accept-show", action="store_true", help="저장해 둔 선택·수동 항목과 마지막 저장 시각 보기")
    g.add_argument("--autocheck-accept-clear", action="store_true", help="저장해 둔 선택·수동 항목 모두 지우기 (--yes 필요)")
    g.add_argument("--show-all", action="store_true", help="--autocheck-show 에서 양호 항목까지 모두 표시")
    g.add_argument("--autocheck-fix", nargs="?", const="latest", metavar="NAME",
                   help="자동 점검 결과에서 조치(기본: 가장 최근). --ids 또는 --fix-scope 와 --yes 필요")
    p.add_argument("--list-snapshots", action="store_true")
    p.add_argument("--restore", metavar="SNAPSHOT_ID")
    p.add_argument("--data-dir", default=DEFAULT_DATA)
    p.add_argument("--items", default=None, help="항목 정의 JSON 경로")
    p.add_argument("--lang", default="ko")
    p.add_argument("--os-release", help=argparse.SUPPRESS)       # 개발·테스트 전용
    p.add_argument("--scripts-dir", help=argparse.SUPPRESS)      # 개발·테스트 전용
    return p.parse_args(argv)


def build_engine(args):
    info = os_info.detect_os(os_release=args.os_release)
    if args.os_release:
        info["policy"]["fix"] = False
    items_path = args.items or str(os_info.resource_path("data/items.json"))
    items = load_items(items_path)
    scripts = args.scripts_dir or os_info.resource_path("scripts")
    for it in items:                           # 스크립트가 실제로 있는 항목만 조치 가능으로 표시
        it["script"] = script_path(scripts, it["id"], info).is_file()
    strict = os.environ.get("ISMS_ALLOW_UNTRUSTED") != "1"
    if strict:
        from isms.util import untrusted_scripts
        bad = untrusted_scripts(scripts)
        if bad:
            tool = os.path.dirname(os.path.abspath(str(scripts)))
            print(f"[오류] 스크립트 경로를 신뢰할 수 없어 실행하지 않습니다: {bad[0][0]}\n"
                  f"       이유: {bad[0][1]}  (같은 문제 {len(bad)}건)\n"
                  f"       root 권한으로 실행하는 스크립트라 소유자가 root 이고 그룹·기타 쓰기 권한이 없어야 합니다.\n"
                  f"       해결:  sudo chown -R root:root {tool} && sudo chmod -R go-w {tool}\n"
                  f"       (개발 중에만 ISMS_ALLOW_UNTRUSTED=1 로 검사를 끌 수 있습니다)", file=sys.stderr)
            sys.exit(2)
    if not strict:
        print("[경고] ISMS_ALLOW_UNTRUSTED=1: 스크립트 경로 신뢰 검사를 끕니다(개발용)", file=sys.stderr)
    return info, Engine(scripts, args.data_dir, info, items, strict_trust=strict)


def select_ids(engine, args):
    items = list(engine.items.values())
    ids = set(args.ids.split(",")) if args.ids else None
    sel = filter_items(items, severity=args.severity, categories=args.category, ids=ids)
    if not args.include_heavy and not ids:
        sel = [i for i in sel if not i["heavy"]]
    return [i["id"] for i in sel]


def noninteractive(args, info, engine):
    ids = select_ids(engine, args)
    if not ids:
        print("선택된 항목이 없습니다.", file=sys.stderr)
        return 2
    results = engine.scan(ids)
    engine.save_last(results)
    kind, before = "scan", results
    if args.fix:
        if not args.yes:
            print("--fix 는 --yes 와 함께 써야 합니다.", file=sys.stderr)
            return 2
        # --ids 로 항목을 직접 지정했으면 그 항목을 조치한다(--autocheck-fix 와 같은 규칙). 그렇지 않으면 --fix-scope 를 따른다.
        want = [i for i in (args.ids or "").split(",") if i]
        targets = engine.select_fixes(results, mode="ids" if want else args.fix_scope,
                                      groups=[g for g in args.fix_groups.split(",") if g],
                                      with_optional=args.with_optional, ids=want)
        rmap = {r["id"]: r for r in results}
        if want:
            miss = [f"{i}({messages.t('st_' + rmap[i]['state']) if i in rmap else '없는 항목'})" for i in want if i not in targets]
            if miss:
                print(f"[안내] 조치하지 않은 항목: {', '.join(miss)} — 취약이 아니거나 이 OS 에서 조치할 수 없는 항목입니다", file=sys.stderr)
        risky = RISKY & set(targets)
        if risky and not args.allow_risky:
            print(f"로그인에 영향을 줄 수 있는 항목은 건너뜁니다: {','.join(sorted(risky))} (--allow-risky 로 허용)", file=sys.stderr)
            targets = [i for i in targets if i not in risky]
        if not targets and not want:
            print("[안내] 조치할 항목이 없습니다 (취약 항목이 없거나 --fix-scope 범위 밖입니다. 선택(?) 항목은 --fix-scope all 또는 --ids 로 지정)",
                  file=sys.stderr)
        if targets:
            after, sid = engine.apply(targets)
            rows = engine.recheck(after, results)        # 조치 후 재점검: 조치를 했으면 항상 실행
            print("\n조치 후 재점검 결과")
            for x in rows:
                print(f"{x['id']:6} {messages.t('st_' + x['before']):8} → {messages.t('st_' + x['after']):8} {x['title']}  [{x['evidence'][:60]}]")
            print(f"재점검 {len(rows)}건: 양호 {sum(1 for x in rows if x['ok'])} · 미해결 {sum(1 for x in rows if not x['ok'])}")
            amap = {r["id"]: r for r in after}
            results = [amap.get(r["id"], r) for r in results]
            engine.save_last(results)
            print(f"스냅샷: {sid}")
            from isms.util import restart_notices
            for iid, msg in restart_notices(after):
                print(f"[주의] {iid}: {msg}", file=sys.stderr)
        kind = "fix"
    rep = build_report(info, results, kind=kind, before=before if kind == "fix" else None)
    for r in rep["results"]:
        st = r.get("fix_state") or r["state"]
        print(f"{r['id']:6} {messages.state_text(r, use_fix=True):14} {r['title']}")
    from isms.util import run_stamp
    stamp = run_stamp()
    fmts = [x for x in (args.format or DEFAULT_FORMATS).split(",") if x]     # --format 을 안 줘도 json+txt 는 항상 저장(스냅샷과 짝이 되는 기록)
    if fmts:
        d, files, note = save_run(rep, fmts, scope=args.scope, base=args.out, stamp=stamp)
        note and print(f"[안내] {note}", file=sys.stderr)
        for p in files:
            print(f"저장됨: {p}")
    gd, gfiles, note = guidefiles.write_guides(results, engine.items, stamp=stamp)
    if gfiles:
        note and print(f"[안내] {note}", file=sys.stderr)
        print(f"가이드 {len(gfiles)}개: {gd}")
    bad = [r for r in results if r["state"] == "VULN" or r.get("fix_state") == "FAILED"]
    return 1 if bad else 0


def autocheck_cmd(args, info, engine):
    """주기 자동 점검 관련 명령. 처리했으면 종료 코드를, 해당 없으면 None 을 돌려준다."""
    ac = autocheck
    if args.autocheck_enable:
        argv = ac.exec_argv(args.data_dir, DEFAULT_DATA, __file__)
        when = args.autocheck_time
        if when is None and sys.stdin.isatty():
            when = input(f"점검을 시작할 시각을 HH:MM 으로 입력하세요 (그냥 엔터 = 야간 {ac.DEFAULT_TIME}): ")
        conf = ac.enable(args.data_dir, args.autocheck_enable, argv, time=when)
        print(f"자동 점검을 켰습니다: {conf['period_days']}일마다 {conf['time']} ({conf['scheduler']}). 점검만 하며 시스템은 바꾸지 않습니다.")
        print(f"결과 위치: {Path(autocheck.autocheck_bases()[0])}  (history.txt, 날짜별 폴더)")
        print("지금 한 번 확인하려면: --autocheck-run --force")
        sel = conf.get("selinux")
        if sel:
            print(f"[SELinux] 스케줄러가 실행할 수 있게 도구 파일 {len(sel['items'])}곳의 라벨을 {sel['type']} 로 바꿨습니다. "
                  "--autocheck-disable 하면 원래대로 되돌립니다.")
            print("          스케줄러로 실제로 도는지 확인: sudo systemctl start isms-autocheck.service  →  --autocheck-status")
        for w in conf.get("warnings") or []:
            print(f"[주의] {w}", file=sys.stderr)
        return 0
    if args.autocheck_accept_show:
        sv = engine.accepted()
        if not sv["items"]:
            print("저장해 둔 선택·수동 항목이 없습니다.")
        else:
            print(f"마지막 저장: {accepted.when_text(sv['saved'])}  ({len(sv['items'])}개)")
            for iid, e in sorted(sv["items"].items()):
                print(f"{iid:6} [{accepted.kind_of(engine, iid)}] {e.get('title', '')}")
        return 0
    if args.autocheck_accept_clear:
        if not args.yes:
            print("--autocheck-accept-clear 는 --yes 와 함께 써야 합니다.", file=sys.stderr)
            return 2
        engine.clear_accepted()
        print("저장해 둔 선택·수동 항목을 모두 지웠습니다.")
        return 0
    if args.autocheck_accept is not None:
        if not args.autocheck_accept:
            if not sys.stdin.isatty():
                print("항목 코드를 함께 주세요. 예: --autocheck-accept U-05,U-13 --yes", file=sys.stderr)
                return 2
            from isms import tui
            tui.accept_flow(engine)
            return 0
        if not args.yes:
            print("--autocheck-accept 는 --yes 와 함께 써야 합니다. (저장된 설정을 덮어씁니다)", file=sys.stderr)
            return 2
        ids = [i for i in args.autocheck_accept.split(",") if i]
        bad = [i for i in ids if i not in engine.items]
        if bad:
            print(f"알 수 없는 항목 코드: {','.join(bad)}", file=sys.stderr)
            return 2
        saved, skipped = engine.save_accepted(ids)
        print(f"저장했습니다: {len(saved)}개 {','.join(saved)}")
        if skipped:
            print(f"저장하지 못한 항목(필수 항목이거나 지금 양호/해당없음): {','.join(skipped)}", file=sys.stderr)
        return 0
    if args.autocheck_disable:
        conf = ac.disable(args.data_dir)
        print("자동 점검을 껐습니다. 기존 결과는 그대로 남겨 둡니다.")
        for w in conf.get("warnings") or []:
            print(f"[주의] {w}", file=sys.stderr)
        return 0
    if args.autocheck_status:
        s = ac.status(args.data_dir)
        print(f"자동 점검: {'켜짐' if s['enabled'] else '꺼짐'}" + (f" · {s['period_days']}일 주기 · 매일 {s['time']} · {s['scheduler']}" if s["enabled"] else ""))
        print(f"마지막 점검: {s['last_run'] or '없음'}" + (f" ({s['last_name']})" if s["last_name"] else ""))
        s["next"] and print(f"다음 점검: {s['next']}")
        s.get("clock_warning") and print(f"[주의] {s['clock_warning']}", file=sys.stderr)
        if s["selinux_mode"]:
            print(f"SELinux: {s['selinux_mode']}" + (f" · 도구 파일 {len(s['labeled'])}곳에 bin_t 라벨 적용 중" if s["labeled"] else ""))
            if s["enabled"]:
                for ln in ac.denials():
                    print(f"[SELinux 거부] {ln}", file=sys.stderr)
        return 0
    if args.autocheck_run:
        res = ac.run_scheduled(engine, force=args.force)
        if res["status"] == "disabled":
            print("자동 점검이 꺼져 있습니다. (--autocheck-enable 로 켜거나 --force 로 지금 실행)")
        elif res["status"] == "not_due":
            print(f"아직 주기가 지나지 않았습니다. 다음 점검: {res['next']}")
        else:
            c = res["counts"]
            print(f"자동 점검 완료: 취약(필수) {c['REQ']} · 취약(선택) {c['OPT']} · 수동점검 {c['MAN']} · 양호 {c['GOOD']}")
            print("비교: " + ("첫 점검(비교 기준 없음)" if res["first"] else f"변경 {len(res['changes'])}건" + (
                f" (악화 {sum(1 for x in res['changes'] if x['dir'] == '악화')})" if res["changes"] else "")))
            res["note"] and print(f"[안내] {res['note']}", file=sys.stderr)
            res.get("clock_warning") and print(f"[주의] {res['clock_warning']}", file=sys.stderr)
            print(f"저장: {res['dir']}  ·  이력: {res['history']}")
        return 0
    if args.autocheck_history:
        for b in ac.autocheck_bases():
            text = ac.read_history(b)
            if text:
                print(text, end="")
                return 0
        print("자동 점검 기록이 없습니다.")
        return 0
    if args.autocheck_list:
        runs = ac.list_runs()
        for r in runs:
            c = r["counts"]
            print(f"{r['name']}  취약(필수) {c.get('REQ', 0)} · 취약(선택) {c.get('OPT', 0)} · 수동점검 {c.get('MAN', 0)} · 양호 {c.get('GOOD', 0)}  변경 {r['changes']}건")
        runs or print("저장된 자동 점검 결과가 없습니다.")
        return 0
    if args.autocheck_show:
        run = ac.find_run(args.autocheck_show)
        c = run["counts"]
        print(f"{run['name']}  취약(필수) {c.get('REQ', 0)} · 취약(선택) {c.get('OPT', 0)} · 수동점검 {c.get('MAN', 0)} · 양호 {c.get('GOOD', 0)}")
        for r in run["results"]:
            if args.show_all or r["cat"] not in ("GOOD", "NA"):
                print(f"{r['id']:6} {ac.cat_text(r):10} {r['title']}")
        print(f"보고서: {run['dir']}/report.txt   가이드: {run['dir']}/guide/")
        return 0
    if args.autocheck_fix:
        if not args.yes:
            print("--autocheck-fix 는 --yes 와 함께 써야 합니다.", file=sys.stderr)
            return 2
        run = ac.find_run(args.autocheck_fix)
        ids = [i for i in (args.ids or "").split(",") if i]
        res = ac.apply_from_run(engine, run, mode="ids" if ids else args.fix_scope, ids=ids,
                                groups=[g for g in args.fix_groups.split(",") if g], with_optional=args.with_optional,
                                allow_risky=args.allow_risky)
        if res["skipped_risky"]:
            print(f"로그인에 영향을 줄 수 있는 항목은 건너뜁니다: {','.join(res['skipped_risky'])} (--allow-risky 로 허용)", file=sys.stderr)
        if not res["targets"]:
            print("조치할 항목이 없습니다.")
            return 0
        print("조치 후 재점검 결과")
        for x in res["rechecks"]:
            print(f"{x['id']:6} {messages.t('st_' + x['before']):8} → {messages.t('st_' + x['after']):8} {x['title']}  [{x['evidence'][:60]}]")
        print(f"조치 {len(res['fixed'])}건 성공 · {len(res['failed'])}건 실패 · 스냅샷: {res['sid']}")
        return 1 if res["failed"] else 0
    return None


def main(argv=None):
    args = parse_args(argv or sys.argv[1:])
    messages.LANG = args.lang if args.lang in messages.MESSAGES else "ko"
    try:
        info, engine = build_engine(args)
    except (os_info.OSDetectError, ItemError, OSError, ValueError) as e:
        print(f"[오류] {e}", file=sys.stderr)
        return 2
    if not info["policy"]["run"]:
        print(f"[중단] {messages.t('need_root')}", file=sys.stderr)
        return 2
    try:
        if args.list_snapshots:
            for s in engine.snaps.list():
                print(f"{s['id']}  {s['created'][:19]}  항목 {len(s['items'])}개  파일 {s['files']}개")
            return 0
        if args.restore:
            if not args.yes:
                print("복구는 --yes 가 필요합니다.", file=sys.stderr)
                return 2
            r = engine.restore(args.restore)
            print(messages.t("restore_done", ok=len(r["ok"]), fail=len(r["fail"])))
            return 1 if r["fail"] else 0
        rc = autocheck_cmd(args, info, engine)
        if rc is not None:
            return rc
        if args.scan_only or args.fix or args.ids or args.severity or args.format:
            return noninteractive(args, info, engine)
        if not sys.stdin.isatty():
            print("대화형 실행에는 터미널이 필요합니다. --scan-only 등 옵션을 사용하세요.", file=sys.stderr)
            return 2
        from isms import tui
        return tui.main_loop(engine, info)
    except EngineBusy as e:
        print(f"[오류] {e}", file=sys.stderr)
        return 2
    except (autocheck.AutocheckError, OSError) as e:
        print(f"[오류] {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n중단했습니다.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
