"""날짜별 스냅샷 생성과 복구.

조치 직전에 항목이 선언한 대상(touches.files)을 복사해 두고, 복구 시 그 시점으로 되돌린다.
- 파일 내용, 소유자(uid/gid), 권한을 복원한다. 조치 때 새로 생긴 파일은 복구 시 제거한다.
- 복구 전에는 해시로 백업이 손상되지 않았는지 검증한다.
- 심볼릭 링크는 따라가지 않고 링크 자체를 기록한다(링크를 이용한 엉뚱한 파일 덮어쓰기 방지).
"""
import hashlib
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

from .util import ensure_private_dir, now_stamp, now_iso, atomic_write_json, audit

MAX_FILE = 50 * 1024 * 1024      # 파일 하나 50MB 초과는 백업하지 않는다
KEEP_DEFAULT = 20                # 보관할 스냅샷 개수


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class SnapshotStore:
    systemctl = ["systemctl"]        # 테스트에서 가짜 명령으로 바꿀 수 있다
    selinuxenabled = ["selinuxenabled"]
    restorecon = ["restorecon", "-F"]

    def __init__(self, data_dir, root_prefix=""):
        """root_prefix 는 테스트용이다. 대상 경로 앞에 붙여 실제 시스템 대신 시험용 디렉터리를 쓴다."""
        self.data_dir = Path(data_dir)
        self.root = ensure_private_dir(self.data_dir / "snapshots")
        self.prefix = root_prefix

    def _real(self, path):
        return Path(self.prefix + path) if self.prefix else Path(path)

    # ---------- 생성 ----------
    def create(self, item_ids, files_by_item, note="", services_by_item=None):
        """files_by_item: {항목코드: [파일 경로, ...]}. 생성한 스냅샷 id 를 돌려준다."""
        sid = now_stamp()
        base = sid
        n = 2
        while (self.root / sid).exists():
            sid = f"{base}-{n}"
            n += 1
        sdir = ensure_private_dir(self.root / sid)
        files_dir = ensure_private_dir(sdir / "files")
        entries = []
        seen = {}
        for iid in item_ids:
            for p in files_by_item.get(iid, []):
                if p in seen:
                    seen[p]["items"].append(iid)
                    continue
                e = self._record(p, files_dir, len(entries))
                e["items"] = [iid]
                seen[p] = e
                entries.append(e)
        svc = {}
        for iid in item_ids:
            for unit, en, ac in (services_by_item or {}).get(iid, []):
                svc.setdefault(unit, {"unit": unit, "enabled": en, "active": ac, "items": []})["items"].append(iid)
        manifest = {"schema": 1, "id": sid, "created": now_iso(), "note": note,
                    "items": list(item_ids), "entries": entries, "services": list(svc.values())}
        atomic_write_json(sdir / "manifest.json", manifest)
        audit(self.data_dir, "snapshot_create", id=sid, items=list(item_ids), files=len(entries))
        return sid

    def _record(self, path, files_dir, idx):
        real = self._real(path)
        e = {"path": path, "existed": False}
        try:
            st = os.lstat(real)
        except FileNotFoundError:
            return e
        e["existed"] = True
        e["mode"] = stat.S_IMODE(st.st_mode)
        e["uid"], e["gid"] = st.st_uid, st.st_gid
        if stat.S_ISLNK(st.st_mode):
            e["kind"] = "symlink"
            e["target"] = os.readlink(real)
            return e
        if not stat.S_ISREG(st.st_mode):
            e["kind"] = "other"          # 디렉터리 등은 권한만 기록한다
            return e
        if st.st_size > MAX_FILE:
            e["kind"] = "toolarge"
            return e
        e["kind"] = "file"
        name = f"{idx:04d}.bak"
        dst = files_dir / name
        with open(real, "rb") as src:
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(src, out)
        e["backup"] = name
        e["sha256"] = _sha256(dst)
        return e

    # ---------- 조회 ----------
    def list(self):
        out = []
        for d in sorted(self.root.iterdir(), reverse=True):
            mf = d / "manifest.json"
            if d.is_dir() and not d.is_symlink() and mf.is_file():
                try:
                    m = json.loads(mf.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                out.append({"id": m["id"], "created": m["created"], "items": m["items"],
                            "files": len(m["entries"]), "note": m.get("note", "")})
        return out

    def load(self, sid):
        if not sid or "/" in sid or sid.startswith("."):
            raise ValueError("잘못된 스냅샷 id")
        mf = self.root / sid / "manifest.json"
        return json.loads(mf.read_text(encoding="utf-8"))

    # ---------- 복구 ----------
    def verify(self, sid):
        """백업 파일이 손상되지 않았는지 확인한다. 문제 목록(빈 리스트면 정상)을 돌려준다."""
        m = self.load(sid)
        problems = []
        for e in m["entries"]:
            if e.get("kind") == "file":
                b = self.root / sid / "files" / e["backup"]
                if not b.is_file() or _sha256(b) != e["sha256"]:
                    problems.append(f"{e['path']}: 백업 파일이 손상되었거나 없습니다")
        return problems

    def restore(self, sid, only_items=None):
        """스냅샷 시점으로 복구한다. {ok:[...], fail:[(경로, 사유)]} 를 돌려준다."""
        problems = self.verify(sid)
        if problems:
            return {"ok": [], "fail": [(p, "검증 실패") for p in problems]}
        m = self.load(sid)
        ok, fail = [], []
        for e in m["entries"]:
            if only_items and not set(e["items"]) & set(only_items):
                continue
            try:
                self._restore_one(sid, e)
                ok.append(e["path"])
            except OSError as ex:
                fail.append((e["path"], str(ex)))
        self._relabel([p for p in ok if not p.startswith("service:")])
        for sv in m.get("services", []):
            if only_items and not set(sv["items"]) & set(only_items):
                continue
            try:
                self._restore_service(sv)
                ok.append(f"service:{sv['unit']}")
            except (OSError, subprocess.SubprocessError, ValueError) as ex:
                fail.append((f"service:{sv['unit']}", str(ex)))
        audit(self.data_dir, "snapshot_restore", id=sid, ok=len(ok), fail=len(fail))
        return {"ok": ok, "fail": fail}

    def _relabel(self, paths):
        """복구한 파일의 SELinux 라벨을 정책 기본값으로 맞춘다(라벨이 틀리면 로그인 등이 거부될 수 있다).
        SELinux 가 꺼져 있거나 명령이 없으면 조용히 넘어간다. 테스트용 root_prefix 사용 시에는 하지 않는다."""
        if self.prefix or not paths:
            return
        try:
            if subprocess.run(self.selinuxenabled, capture_output=True, timeout=10, check=False).returncode != 0:
                return
            for i in range(0, len(paths), 50):
                subprocess.run(self.restorecon + paths[i:i + 50], capture_output=True, timeout=60, check=False)
        except (OSError, subprocess.SubprocessError):
            pass

    def _sc(self, *args):
        r = subprocess.run(self.systemctl + list(args), capture_output=True, text=True, timeout=60, check=False)
        return r

    def _restore_service(self, sv):
        """서비스를 조치 전 상태(부팅 시 자동 시작 여부, 동작 여부)로 되돌린다."""
        from .runner import _UNIT_RE, _STATE_RE
        unit, en, ac = sv["unit"], sv["enabled"], sv["active"]
        if not (_UNIT_RE.match(unit) and _STATE_RE.match(en) and _STATE_RE.match(ac)):
            raise ValueError("서비스 정보가 올바르지 않습니다")
        cur = self._sc("is-enabled", unit).stdout.strip()
        if en == "masked" and cur != "masked":
            self._sc("mask", unit)
        elif en != "masked" and cur == "masked":
            self._sc("unmask", unit)
        if en == "enabled" and cur != "enabled":
            r = self._sc("enable", unit)
        elif en == "disabled" and cur not in ("disabled", "masked"):
            r = self._sc("disable", unit)
        else:
            r = None
        if r is not None and r.returncode != 0:
            raise OSError(f"{unit}: 부팅 설정 복구 실패: {r.stderr.strip()[:100]}")
        now_active = self._sc("is-active", unit).stdout.strip() == "active"
        if ac == "active" and not now_active:
            r = self._sc("start", unit)
        elif ac in ("inactive", "failed") and now_active:
            r = self._sc("stop", unit)
        else:
            r = None
        if r is not None and r.returncode != 0:
            raise OSError(f"{unit}: 동작 상태 복구 실패: {r.stderr.strip()[:100]}")

    def _restore_one(self, sid, e, files_dir=None):
        real = self._real(e["path"])
        if not e["existed"]:
            # 조치 전에는 없던 파일 → 조치로 생겼다면 제거
            if os.path.isdir(real) and not os.path.islink(real):
                os.rmdir(real)               # 조치로 만든 빈 디렉터리(예: 새 홈 디렉터리)만 제거. 내용이 있으면 실패로 남긴다
            elif os.path.lexists(real):
                os.unlink(real)
            return
        kind = e.get("kind")
        if kind == "file":
            src = (files_dir or self.root / sid / "files") / e["backup"]
            if os.path.islink(real):
                os.unlink(real)              # 링크를 따라 쓰지 않는다
            tmp = real.with_name(f".{real.name}.isms-restore")
            shutil.copyfile(src, tmp)
            os.chown(tmp, e["uid"], e["gid"])
            os.chmod(tmp, e["mode"])
            os.replace(tmp, real)
        elif kind == "symlink":
            if os.path.lexists(real):
                os.unlink(real)
            os.symlink(e["target"], real)
            os.lchown(real, e["uid"], e["gid"])
        elif kind == "other":
            os.chown(real, e["uid"], e["gid"])
            os.chmod(real, e["mode"])
        else:
            raise OSError("백업되지 않은 대상이라 복구할 수 없습니다(용량 초과 등)")

    # ---------- 항목별 체크포인트 (조치 중 실패한 항목만 되돌리기 위한 임시 백업) ----------
    # 조치 전 스냅샷(create)은 '조치 전 전체' 상태라서, 같은 파일을 쓰는 항목 중 뒤 항목이 실패했을 때
    # 그 스냅샷으로 되돌리면 앞 항목이 이미 성공시킨 수정까지 지워진다. 그래서 항목을 조치하기 직전의
    # 상태를 따로 저장해 두고, 그 항목이 실패하면 그 시점으로만 되돌린다. 항목이 끝나면 곧바로 지운다.
    # 사용자가 보는 스냅샷 목록(list)과 보관 개수(prune)에는 들어가지 않는다.
    def _cp_root(self):
        return ensure_private_dir(self.data_dir / "checkpoints")

    def cleanup_checkpoints(self):
        """비정상 종료로 남은 임시 체크포인트를 지운다. 엔진 잠금을 잡은 상태에서만 부른다."""
        root = self.data_dir / "checkpoints"
        n = 0
        if root.is_dir() and not root.is_symlink():
            for d in root.iterdir():
                shutil.rmtree(d, ignore_errors=True)
                n += 1
        return n

    def checkpoint(self, item_id, paths, services=()):
        """항목을 조치하기 직전의 파일·서비스 상태를 임시로 저장하고 체크포인트를 돌려준다.
        paths: 이 항목이 바꿀 파일 경로 목록, services: [(유닛, 부팅상태, 동작상태)] (조회에 실패하면 이 값을 쓴다)."""
        base = ensure_private_dir(self._cp_root() / f"{item_id}-{os.getpid()}-{now_stamp()}")
        try:
            files_dir = ensure_private_dir(base / "files")
            entries = []
            for p in dict.fromkeys(paths):
                e = self._record(p, files_dir, len(entries))
                entries.append(e)
            svc = []
            for unit, en0, ac0 in services:
                en, ac = self._service_state(unit, en0, ac0)
                svc.append({"unit": unit, "enabled": en, "active": ac})
        except BaseException:
            shutil.rmtree(base, ignore_errors=True)
            raise
        return {"item": item_id, "dir": base, "files_dir": files_dir, "entries": entries, "services": svc}

    def _service_state(self, unit, en0, ac0):
        """서비스의 현재 부팅 설정·동작 상태. 조회 결과가 이상하면 조치 전에 구한 값을 쓴다."""
        from .runner import _STATE_RE
        try:
            en = self._sc("is-enabled", unit).stdout.strip().splitlines()[0:1]
            ac = self._sc("is-active", unit).stdout.strip().splitlines()[0:1]
        except (OSError, subprocess.SubprocessError):
            return en0, ac0
        en = en[0] if en and _STATE_RE.match(en[0]) else en0
        ac = ac[0] if ac and _STATE_RE.match(ac[0]) else ac0
        return en, ac

    def rollback(self, cp):
        """체크포인트 시점으로 되돌린다. {ok:[...], fail:[(경로, 사유)]} (restore 와 같은 형식)."""
        ok, fail = [], []
        for e in cp["entries"]:
            try:
                if e.get("kind") == "file":
                    b = cp["files_dir"] / e["backup"]
                    if not b.is_file() or _sha256(b) != e["sha256"]:
                        raise OSError("백업 파일이 손상되었거나 없습니다")
                self._restore_one(None, e, files_dir=cp["files_dir"])
                ok.append(e["path"])
            except OSError as ex:
                fail.append((e["path"], str(ex)))
        self._relabel(ok)
        for sv in cp["services"]:
            try:
                self._restore_service(sv)
                ok.append(f"service:{sv['unit']}")
            except (OSError, subprocess.SubprocessError, ValueError) as ex:
                fail.append((f"service:{sv['unit']}", str(ex)))
        audit(self.data_dir, "checkpoint_rollback", item=cp["item"], ok=len(ok), fail=len(fail))
        return {"ok": ok, "fail": fail}

    def discard(self, cp):
        shutil.rmtree(cp["dir"], ignore_errors=True)

    # ---------- 정리 ----------
    def prune(self, keep=KEEP_DEFAULT):
        snaps = self.list()
        for s in snaps[keep:]:
            shutil.rmtree(self.root / s["id"], ignore_errors=True)
        return max(0, len(snaps) - keep)
