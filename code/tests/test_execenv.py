import re
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from isms import autocheck as ac        # noqa: E402
from isms import execenv as ee          # noqa: E402

CP = subprocess.CompletedProcess


class FakeSelinux:
    """stat / semanage / restorecon / chcon 를 흉내 낸다. types: 경로 → 타입. rules: semanage 정규식 → 타입."""

    def __init__(self, types, fail_semanage=False, fail_restorecon_on=None):
        self.types = dict(types)
        self.default = dict(types)
        self.rules = {}
        self.cmds = []
        self.fail_semanage = fail_semanage
        self.fail_restorecon_on = fail_restorecon_on

    def _apply_rules(self, path, rec):
        for p in self.types:
            if p == path or (rec and p.startswith(path + "/")):
                self.types[p] = self.default[p]
                for rx, t in self.rules.items():
                    if re.fullmatch(rx, p):
                        self.types[p] = t

    def __call__(self, cmd, **kw):
        self.cmds.append(cmd)
        if cmd[0] == "stat":
            t = self.types.get(cmd[-1])
            return CP(cmd, 0 if t else 1, f"unconfined_u:object_r:{t}:s0\n" if t else "", "")
        if cmd[:2] == ["semanage", "fcontext"]:
            if self.fail_semanage:
                return CP(cmd, 1, "", "ValueError: boom")
            op, rx = cmd[2], cmd[-1]
            if op == "-d":
                return CP(cmd, 0, "", "") if self.rules.pop(rx, None) else CP(cmd, 1, "", "ValueError: not defined")
            if op == "-a" and rx in self.rules:
                return CP(cmd, 1, "", "already defined")
            self.rules[rx] = cmd[4]
            return CP(cmd, 0, "", "")
        if cmd[0] == "restorecon":
            if self.fail_restorecon_on and cmd[-1] == self.fail_restorecon_on:
                return CP(cmd, 1, "", "denied")
            self._apply_rules(cmd[-1], "-R" in cmd)
            return CP(cmd, 0, "", "")
        if cmd[0] == "chcon":
            path, rec = cmd[-1], "-R" in cmd
            for p in self.types:
                if p == path or (rec and p.startswith(path + "/")):
                    self.types[p] = cmd[2]
            return CP(cmd, 0, "", "")
        raise AssertionError(cmd)


def fs(tmp_path, mode="1"):
    d = tmp_path / "selinuxfs"
    d.mkdir(exist_ok=True)
    (d / "enforce").write_text(mode)
    return str(d)


def tool_tree(tmp_path):
    """소스로 실행하는 도구 폴더 모양(code/ 아래 isms, scripts, data, main.py)."""
    code = tmp_path / "home" / "isms_tool" / "code"
    for d in ("isms", "scripts/items", "data", "tests", "docs"):
        (code / d).mkdir(parents=True)
    (code / "main.py").write_text("")
    (code / "isms" / "engine.py").write_text("")
    (code / "scripts" / "items" / "U-01.sh").write_text("")
    (code / "tests" / "t.py").write_text("")
    return code


def which_all(name):
    return "/usr/sbin/" + name


def test_selinux_mode(tmp_path):
    assert ee.selinux_mode(fs(tmp_path, "1")) == "enforcing"
    assert ee.selinux_mode(fs(tmp_path, "0")) == "permissive"
    assert ee.selinux_mode(str(tmp_path / "없음")) is None


def test_targets_source_picks_tool_dirs_only(tmp_path):
    code = tool_tree(tmp_path)
    t = ee.label_targets(["/usr/bin/python3", str(code / "main.py")], frozen=False)
    names = {(p.name, rec) for p, rec in t}
    assert ("isms", True) in names and ("scripts", True) in names and ("data", True) in names and ("main.py", False) in names
    assert not any(p.name in ("tests", "docs") for p, _ in t)
    assert all(p != code.parent and p != tmp_path / "home" for p, _ in t)          # 도구 폴더의 부모(홈)는 절대 고르지 않는다


def test_targets_frozen_onefile_and_onedir(tmp_path):
    home = tmp_path / "home"
    (home / "app" / "_internal").mkdir(parents=True)
    one = home / "isms_run_gui"
    one.write_text("")
    assert ee.label_targets([], frozen=True, executable=one) == [(one.resolve(), False)]          # 단일 파일: 파일만
    exe = home / "app" / "isms_run_gui"
    exe.write_text("")
    t = ee.label_targets([], frozen=True, executable=exe)
    assert t == [(exe.resolve(), False), ((home / "app" / "_internal").resolve(), True)]       # 폴더형: 실행 파일 + _internal


def test_prepare_labels_and_restore_roundtrip(tmp_path):
    exe = tmp_path / "home" / "isms_run_gui"
    exe.parent.mkdir()
    exe.write_text("")
    key = str(exe.resolve())
    se = FakeSelinux({key: "user_home_t"})
    rec, warns = ee.prepare([], fs=fs(tmp_path), run=se, which=which_all, frozen=True, executable=exe)
    assert se.types[key] == "bin_t" and warns == []
    assert rec["type"] == "bin_t" and rec["items"] == [{"path": key, "recursive": False, "orig_type": "user_home_t", "mode": "semanage"}]
    assert any(c[:3] == ["semanage", "fcontext", "-a"] for c in se.cmds) and ["restorecon", key] in se.cmds
    assert ee.restore(rec, run=se, which=which_all) == []
    assert se.types[key] == "user_home_t" and not se.rules               # 규칙도 지우고 원래 라벨로


def test_prepare_skips_when_not_needed(tmp_path):
    exe = tmp_path / "isms_run_gui"
    exe.write_text("")
    key = str(exe.resolve())
    for t in ("bin_t", "etc_t"):                                           # 이미 맞거나, 건드리면 안 되는 타입
        se = FakeSelinux({key: t})
        rec, _ = ee.prepare([], fs=fs(tmp_path), run=se, which=which_all, frozen=True, executable=exe)
        assert rec is None and not any(c[0] != "stat" for c in se.cmds)
    se = FakeSelinux({key: "user_home_t"})                                 # SELinux 꺼짐
    rec, _ = ee.prepare([], fs=str(tmp_path / "없음"), run=se, which=which_all, frozen=True, executable=exe)
    assert rec is None and se.cmds == []


def test_prepare_tree_uses_recursive_rule_and_escapes(tmp_path):
    code = tool_tree(tmp_path)
    types = {str(code / "main.py"): "user_home_t", str(code / "isms"): "user_home_t",
             str(code / "isms" / "engine.py"): "user_home_t", str(code / "scripts"): "user_home_t",
             str(code / "scripts" / "items" / "U-01.sh"): "user_home_t", str(code / "data"): "user_home_t",
             "/usr/bin/python3": "bin_t"}
    se = FakeSelinux(types)
    rec, _ = ee.prepare(["/usr/bin/python3", str(code / "main.py")], fs=fs(tmp_path), run=se, which=which_all, frozen=False)
    assert se.types[str(code / "isms" / "engine.py")] == "bin_t" and se.types[str(code / "scripts" / "items" / "U-01.sh")] == "bin_t"
    rx = [c[-1] for c in se.cmds if c[:3] == ["semanage", "fcontext", "-a"]]
    assert any(r.endswith("/isms(/.*)?") for r in rx) and any(r.endswith("/main\\.py") for r in rx)
    assert ee.restore(rec, run=se, which=which_all) == []
    assert set(se.types.values()) <= {"user_home_t", "bin_t"} and se.types[str(code / "isms")] == "user_home_t"


def test_prepare_falls_back_to_chcon(tmp_path):
    exe = tmp_path / "isms_run_gui"
    exe.write_text("")
    key = str(exe.resolve())
    # semanage 가 없으면 chcon
    se = FakeSelinux({key: "user_home_t"})
    rec, _ = ee.prepare([], fs=fs(tmp_path), run=se, which=lambda n: "/usr/bin/chcon" if n == "chcon" else None, frozen=True, executable=exe)
    assert rec["items"][0]["mode"] == "chcon" and se.types[key] == "bin_t"
    # semanage 가 있는데 실패하면 chcon 으로 대신하고 경고
    se = FakeSelinux({key: "user_home_t"}, fail_semanage=True)
    rec, warns = ee.prepare([], fs=fs(tmp_path), run=se, which=which_all, frozen=True, executable=exe)
    assert rec["items"][0]["mode"] == "chcon" and se.types[key] == "bin_t" and "임시 라벨" in warns[0]
    # 도구가 전혀 없으면 막는다
    with pytest.raises(ee.ExecEnvError):
        ee.prepare([], fs=fs(tmp_path), run=se, which=lambda n: None, frozen=True, executable=exe)


def test_prepare_failure_rolls_back_and_nfs_refused(tmp_path):
    code = tool_tree(tmp_path)
    types = {str(code / "isms"): "user_home_t", str(code / "scripts"): "user_home_t", str(code / "data"): "user_home_t",
             str(code / "main.py"): "user_home_t", "/usr/bin/python3": "bin_t"}
    se = FakeSelinux(types, fail_restorecon_on=str(code / "main.py"))
    no_chcon = lambda n: None if n == "chcon" else "/usr/sbin/" + n                       # noqa: E731  (임시 라벨 대안도 없는 경우)
    with pytest.raises(ee.ExecEnvError):
        ee.prepare(["/usr/bin/python3", str(code / "main.py")], fs=fs(tmp_path), run=se, which=no_chcon, frozen=False)
    assert se.types[str(code / "isms")] == "user_home_t" and not se.rules                  # 앞서 바꾼 것도 되돌렸다
    exe = tmp_path / "x"
    exe.write_text("")
    with pytest.raises(ee.ExecEnvError, match="파일시스템"):
        ee.prepare([], fs=fs(tmp_path), run=FakeSelinux({str(exe.resolve()): "nfs_t"}), which=which_all, frozen=True, executable=exe)


def test_prepare_again_keeps_original_label_from_previous(tmp_path):
    exe = tmp_path / "isms_run_gui"
    exe.write_text("")
    key = str(exe.resolve())
    se = FakeSelinux({key: "user_home_t"})
    rec1, _ = ee.prepare([], fs=fs(tmp_path), run=se, which=which_all, frozen=True, executable=exe)
    rec2, _ = ee.prepare([], previous=rec1, fs=fs(tmp_path), run=se, which=which_all, frozen=True, executable=exe)   # 다시 켜도
    assert rec2["items"][0]["orig_type"] == "user_home_t"                                  # 원래 라벨을 잃지 않는다
    ee.restore(rec2, run=se, which=which_all)
    assert se.types[key] == "user_home_t"


def test_restore_reports_errors_without_stopping(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_text(""), b.write_text("")
    se = FakeSelinux({str(a): "bin_t", str(b): "bin_t"}, fail_restorecon_on=str(a))
    rec = {"items": [{"path": str(a), "recursive": False, "orig_type": "user_home_t", "mode": "chcon"},
                     {"path": str(b), "recursive": False, "orig_type": "user_home_t", "mode": "chcon"}]}
    errs = ee.restore(rec, run=se, which=which_all)
    assert len(errs) == 1 and str(a) in errs[0] and se.types[str(b)] == "bin_t".replace("bin_t", se.default[str(b)])


def test_recent_denials_filters_by_tool_name():
    log = ('type=AVC msg=audit(1.2:3): avc:  denied  { execute } for pid=1 comm="(isms_run_gui)" name="isms_run_gui" '
           'scontext=system_u:system_r:init_t:s0 tcontext=unconfined_u:object_r:user_home_t:s0 tclass=file permissive=0\n'
           'type=AVC msg=audit(1.2:4): avc:  denied  { read } for pid=9 comm="httpd" name="x" scontext=a tcontext=b\n')
    run = lambda c, **k: CP(c, 0, log, "")                                               # noqa: E731
    got = ee.recent_denials(["isms_run_gui"], run=run)
    assert len(got) == 1 and "init_t" in got[0] and "httpd" not in got[0]
    assert ee.recent_denials(["없는이름"], run=run) == []
    boom = lambda c, **k: (_ for _ in ()).throw(FileNotFoundError())                    # noqa: E731  (ausearch·journalctl 없음)
    assert ee.recent_denials(["isms"], run=boom) == []


def test_noexec_mount_detection(tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text("/dev/sda1 / ext4 rw,relatime 0 0\n/dev/sda2 /home ext4 rw,noexec 0 0\ntmpfs /tmp tmpfs rw,nosuid 0 0\n"
                      "/dev/sda3 /home/ok ext4 rw,relatime 0 0\n")
    assert ee.noexec_mount("/home/u/tool", mounts) == "/home"
    assert ee.noexec_mount("/home/ok/tool", mounts) is None                    # 더 안쪽 마운트가 우선
    assert ee.noexec_mount("/usr/bin/python3", mounts) is None
    w = ee.mount_warnings(["/home/u/python"], frozen=False, mounts=mounts)
    assert len(w) == 1 and "noexec" in w[0]
    mounts.write_text("tmpfs /mnt/scratch tmpfs rw,noexec 0 0\n")
    one = tmp_path / "isms_run_gui"
    one.write_text("")
    w = ee.mount_warnings([], frozen=True, executable=one, mounts=mounts, tmpdir="/mnt/scratch")
    assert len(w) == 1 and "단일 파일" in w[0]


# ---------------- autocheck.enable / disable 와 이어지는 부분 ----------------
def patch_env(monkeypatch, se, tmp_path):
    monkeypatch.setattr(ee, "SELINUXFS", fs(tmp_path))
    monkeypatch.setattr(ee, "selinux_mode", lambda f=None: "enforcing")
    monkeypatch.setattr(ee, "which", which_all, raising=False)
    orig = ee.prepare
    monkeypatch.setattr(ee, "prepare", lambda argv, previous=None, **k: orig(argv, previous=previous, which=which_all, frozen=True,
                                                                              executable=Path(argv[0]), **{x: y for x, y in k.items() if x == "run"}))


def test_enable_labels_and_disable_restores(tmp_path, monkeypatch):
    exe = tmp_path / "home" / "isms_run_gui"
    exe.parent.mkdir()
    exe.write_text("")
    key = str(exe.resolve())
    se = FakeSelinux({key: "user_home_t"})
    patch_env(monkeypatch, se, tmp_path)

    def run(c, **k):
        return CP(c, 0, "", "") if c[0] == "systemctl" else se(c, **k)

    sd, cron, data = tmp_path / "sd", tmp_path / "cron", tmp_path / "data"
    sd.mkdir(), cron.mkdir(), data.mkdir()
    conf = ac.enable(data, 30, [str(exe)], run=run, systemd_dir=sd, cron_dir=cron, use_systemd=True)
    assert se.types[key] == "bin_t" and conf["selinux"]["items"][0]["orig_type"] == "user_home_t"
    assert ac.status(data)["labeled"] == [key]
    assert "autocheck_selinux_label" in (data / "audit.log").read_text()
    # 다시 켜도 원래 라벨 기록을 잃지 않는다
    ac.enable(data, 15, [str(exe)], run=run, systemd_dir=sd, cron_dir=cron, use_systemd=True)
    conf = ac.disable(data, run=run, systemd_dir=sd, cron_dir=cron)
    assert conf["warnings"] == [] and conf["selinux"] is None and se.types[key] == "user_home_t"


def test_enable_failure_after_labeling_rolls_label_back(tmp_path, monkeypatch):
    exe = tmp_path / "home" / "isms_run_gui"
    exe.parent.mkdir()
    exe.write_text("")
    key = str(exe.resolve())
    se = FakeSelinux({key: "user_home_t"})
    patch_env(monkeypatch, se, tmp_path)

    def run(c, **k):
        return CP(c, 1, "", "denied") if c[0] == "systemctl" else se(c, **k)

    sd, data = tmp_path / "sd", tmp_path / "data"
    sd.mkdir(), data.mkdir()
    with pytest.raises(ac.AutocheckError):
        ac.enable(data, 7, [str(exe)], run=run, systemd_dir=sd, cron_dir=tmp_path, use_systemd=True)
    assert se.types[key] == "user_home_t" and not ac.load_conf(data)["enabled"]


def test_enable_refuses_when_label_cannot_be_prepared(tmp_path, monkeypatch):
    exe = tmp_path / "isms_run_gui"
    exe.write_text("")
    se = FakeSelinux({str(exe.resolve()): "nfs_t"})
    patch_env(monkeypatch, se, tmp_path)
    sd, data = tmp_path / "sd", tmp_path / "data"
    sd.mkdir(), data.mkdir()
    with pytest.raises(ac.AutocheckError, match="켜지 않았습니다"):
        ac.enable(data, 7, [str(exe)], run=lambda c, **k: se(c, **k) if c[0] != "systemctl" else CP(c, 0, "", ""),
                  systemd_dir=sd, cron_dir=tmp_path, use_systemd=True)
    assert not ac.load_conf(data)["enabled"] and not list(sd.iterdir())                  # 유닛 파일도 만들지 않았다
