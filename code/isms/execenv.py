"""systemd/cron 이 도구를 실행할 수 있는 환경인지 확인하고, 막히는 것을 정리한다.

배경: 사람이 터미널에서 실행하면 되는데 systemd 타이머로 부르면 안 도는 경우가 있다.
  - Rocky/RHEL(SELinux): systemd(init_t)는 홈 폴더 같은 곳의 파일(user_home_t 등)을 실행·읽지 못한다.
      avc: denied { execute } ... scontext=init_t tcontext=user_home_t
    → 자동 점검을 켤 때 도구 파일에 bin_t 라벨을 붙이고, 끌 때 원래대로 되돌린다.
  - 공통: 실행 파일이 noexec 로 마운트된 곳(/home, /tmp 등)에 있으면 어느 배포판이든 실행하지 못한다. → 경고만 한다.
  - Ubuntu(AppArmor): 프로파일은 실행 파일마다 붙는다. 이 도구에는 프로파일이 없어 기본으로는 막지 않으므로 처리하지 않는다.

여기서는 라벨과 마운트 옵션만 다룬다. 실제로 systemd 에서 도는지는 --autocheck-status 가 보여주는 거부 기록으로 확인한다.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

LABEL_TYPE = "bin_t"
# systemd(init_t)가 실행·읽기를 못 하는 흔한 라벨. 이 라벨일 때만 바꾼다.
BAD_TYPES = frozenset({"user_home_t", "user_tmp_t", "tmp_t", "default_t", "unlabeled_t",
                       "home_root_t", "var_t", "usr_t", "mnt_t"})
# 라벨을 바꿀 수 없는 파일시스템(restorecon 이 막힌다)
UNLABELABLE = frozenset({"nfs_t", "cifs_t", "fusefs_t"})
SELINUXFS = "/sys/fs/selinux"
APP_DIRS = ("isms", "scripts", "data")     # 소스로 실행할 때 라벨을 붙일 도구 폴더


class ExecEnvError(RuntimeError):
    pass


# ------------------------------------------------------------------ SELinux 상태·라벨
def selinux_mode(fs=SELINUXFS):
    """'enforcing' / 'permissive' / None(꺼짐 또는 SELinux 없음)."""
    try:
        return "enforcing" if (Path(fs) / "enforce").read_text().strip() == "1" else "permissive"
    except OSError:
        return None


def file_type(path, run=subprocess.run):
    """파일의 SELinux 타입(예: user_home_t). 알 수 없으면 None."""
    try:
        r = run(["stat", "-c", "%C", str(path)], capture_output=True, text=True)
    except OSError:
        return None
    parts = (r.stdout or "").strip().split(":")
    return parts[2] if r.returncode == 0 and len(parts) >= 3 else None


def label_targets(argv, frozen=None, executable=None):
    """라벨을 붙일 (경로, 하위 포함 여부) 목록. 홈 폴더 같은 넓은 폴더 전체는 절대 고르지 않는다.
    결과 폴더(isms-autocheck)는 도구 폴더 옆에 만들어지므로 도구 파일만 고른다."""
    frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    out = []
    if frozen:
        exe = Path(executable or sys.executable).resolve()
        out.append((exe, False))
        if (exe.parent / "_internal").is_dir():            # PyInstaller 폴더형: 실행 파일 옆 _internal 에 라이브러리가 있다
            out.append((exe.parent / "_internal", True))
        return out
    out.append((Path(argv[0]).resolve(), False))
    if len(argv) > 1:
        code = Path(argv[1]).resolve().parent
        for child in sorted(code.iterdir()):
            if child.is_dir() and child.name in APP_DIRS:
                out.append((child, True))
            elif child.is_file() and child.suffix == ".py":
                out.append((child, False))
    return out


def _fc_regex(path, recursive):
    s = re.sub(r"([.^$*+?{}\[\]|()\\])", r"\\\1", str(path))
    return s + ("(/.*)?" if recursive else "")


def _err(r):
    return (r.stderr or r.stdout or "").strip()[:300]


def _label(path, recursive, mode, run):
    if mode == "semanage":
        rx = _fc_regex(path, recursive)
        r = run(["semanage", "fcontext", "-a", "-t", LABEL_TYPE, rx], capture_output=True, text=True)
        if r.returncode != 0:                              # 이미 같은 경로 규칙이 있으면 수정으로 다시 시도
            r = run(["semanage", "fcontext", "-m", "-t", LABEL_TYPE, rx], capture_output=True, text=True)
            if r.returncode != 0:
                raise ExecEnvError(f"semanage fcontext 실패({path}): {_err(r)}")
        cmd = ["restorecon", "-R", str(path)] if recursive else ["restorecon", str(path)]
    else:
        cmd = ["chcon", "-t", LABEL_TYPE] + (["-R"] if recursive else []) + [str(path)]
    r = run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        if mode == "semanage":                             # 규칙만 남지 않게 방금 추가한 규칙을 지운다
            run(["semanage", "fcontext", "-d", _fc_regex(path, recursive)], capture_output=True, text=True)
        raise ExecEnvError(f"{cmd[0]} 실패({path}): {_err(r)}")


def prepare(argv, previous=None, fs=SELINUXFS, run=subprocess.run, which=shutil.which, frozen=None, executable=None):
    """SELinux 가 켜져 있고 도구 파일의 라벨이 systemd 가 못 쓰는 것이면 bin_t 로 바꾼다.
    (기록, 경고 목록)을 돌려준다. 기록은 나중에 restore() 가 원래대로 돌릴 때 쓴다. 바꿀 것이 없으면 기록은 None.
    previous 는 이전에 켰을 때의 기록이다(다시 켜도 원래 라벨을 잃지 않게 이어받는다)."""
    warnings = []
    if not selinux_mode(fs):
        return None, warnings
    prev = {i["path"]: i for i in (previous or {}).get("items", [])}
    use_semanage = bool(which("semanage") and which("restorecon"))
    if not use_semanage and not which("chcon"):
        raise ExecEnvError("SELinux 라벨을 바꿀 도구(semanage/restorecon/chcon)가 없습니다. "
                           "policycoreutils-python-utils 를 설치하거나 도구를 /usr/local/bin 에 두세요.")
    targets = label_targets(argv, frozen, executable)
    items, done = [], []
    try:
        for path, rec in targets:
            now = file_type(path, run)
            kept = prev.get(str(path))
            if now is None:
                continue
            if now == LABEL_TYPE:
                if kept:
                    items.append(kept)
                continue
            if now in UNLABELABLE:
                raise ExecEnvError(f"{path} 는 라벨을 바꿀 수 없는 파일시스템({now})에 있습니다. 도구를 /usr/local/bin 같은 로컬 폴더에 두세요.")
            if now not in BAD_TYPES:
                continue
            mode = "semanage" if use_semanage else "chcon"
            try:
                _label(path, rec, mode, run)
            except ExecEnvError as e:
                if mode != "semanage" or not which("chcon"):
                    raise
                _label(path, rec, "chcon", run)             # 영구 규칙이 안 되면 임시 라벨로 대신한다
                mode = "chcon"
                warnings.append(f"영구 라벨(semanage)을 쓰지 못해 임시 라벨(chcon)로 대신했습니다: {e}. "
                                "파일시스템 재라벨이나 restorecon 을 하면 사라집니다.")
            if file_type(path, run) != LABEL_TYPE:
                raise ExecEnvError(f"라벨을 바꿨지만 {LABEL_TYPE} 가 아닙니다: {path}")
            item = {"path": str(path), "recursive": rec, "orig_type": kept["orig_type"] if kept else now, "mode": mode}
            items.append(item)
            done.append(item)
    except Exception:
        restore({"items": [i for i in done if i["path"] not in prev]}, run=run, which=which)   # 이번에 처음 바꾼 것만 되돌린다
        raise
    cur = {str(p) for p, _ in targets}
    stale = [i for p, i in prev.items() if p not in cur]       # 도구를 옮겨서 더는 안 쓰는 경로
    if stale:
        warnings += restore({"items": stale}, run=run, which=which)
    return ({"items": items, "type": LABEL_TYPE} if items else None), warnings


def restore(record, run=subprocess.run, which=shutil.which):
    """prepare() 가 바꾼 라벨을 원래대로 돌린다. 실패해도 멈추지 않고 오류 문구 목록을 돌려준다."""
    errors = []
    for it in (record or {}).get("items", []):
        path, rec = it["path"], bool(it.get("recursive"))
        if it.get("mode") == "semanage":
            r = run(["semanage", "fcontext", "-d", _fc_regex(path, rec)], capture_output=True, text=True)
            if r.returncode != 0 and "not defined" not in _err(r):
                errors.append(f"semanage 규칙을 지우지 못했습니다({path}): {_err(r)}")
        if not Path(path).exists():
            continue
        if which("restorecon"):
            cmd = ["restorecon", "-R", path] if rec else ["restorecon", path]
        elif which("chcon") and it.get("orig_type"):
            cmd = ["chcon", "-t", it["orig_type"]] + (["-R"] if rec else []) + [path]
        else:
            errors.append(f"라벨을 되돌릴 도구가 없습니다: {path} (원래 타입 {it.get('orig_type')})")
            continue
        r = run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            errors.append(f"라벨을 되돌리지 못했습니다({path}): {_err(r)}")
    return errors


def recent_denials(needles, run=subprocess.run, limit=3):
    """오늘 기록된 SELinux 거부(AVC) 중 도구와 관련된 것. auditd 가 없으면 커널 로그에서 찾는다."""
    out = []
    for cmd in (["ausearch", "-m", "AVC,USER_AVC", "-ts", "today"], ["journalctl", "-k", "--no-pager", "-g", "denied"]):
        try:
            r = run(cmd, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            continue
        out = [ln.strip()[:300] for ln in (r.stdout or "").splitlines()
               if "denied" in ln and any(n in ln for n in needles)]
        if out:
            break
    return out[-limit:]


# ------------------------------------------------------------------ noexec 마운트 (배포판 공통)
def _unescape(s):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def noexec_mount(path, mounts="/proc/mounts"):
    """path 가 noexec 로 마운트된 곳에 있으면 그 마운트 지점을, 아니면 None."""
    try:
        real = os.path.realpath(path)
        best = None
        for line in Path(mounts).read_text().splitlines():
            f = line.split()
            if len(f) < 4:
                continue
            mp = _unescape(f[1])
            if (real == mp or real.startswith(mp.rstrip("/") + "/")) and (best is None or len(mp) >= len(best[0])):
                best = (mp, f[3].split(","))
        return best[0] if best and "noexec" in best[1] else None
    except OSError:
        return None


def mount_warnings(argv, frozen=None, executable=None, mounts="/proc/mounts", tmpdir=None):
    """실행 파일이 noexec 마운트에 있거나(Ubuntu·Rocky 공통) 단일 파일 실행 파일의 임시 폴더가 noexec 면 경고."""
    frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    out = []
    exe = Path(executable or sys.executable).resolve() if frozen else Path(argv[0]).resolve()
    mp = noexec_mount(exe, mounts)
    if mp:
        out.append(f"{exe} 가 noexec 로 마운트된 {mp} 에 있어 systemd 가 실행하지 못합니다. 도구를 /usr/local/bin 등 실행 가능한 곳에 두세요.")
    if frozen and not (exe.parent / "_internal").is_dir():     # 단일 파일은 실행할 때 임시 폴더에 풀린다
        tmp = tmpdir or tempfile.gettempdir()
        mp = noexec_mount(tmp, mounts)
        if mp:
            out.append(f"단일 파일 실행 파일은 {tmp} 에 풀려 실행되는데 {mp} 가 noexec 입니다. 폴더형으로 빌드하거나 TMPDIR 을 실행 가능한 곳으로 바꾸세요.")
    return out
