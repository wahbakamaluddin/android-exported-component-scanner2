import shlex

from aecs.device import executor as mod
from aecs.proc import Result


def _capture(monkeypatch):
    seen = []
    monkeypatch.setattr(mod, "run", lambda cmd, timeout=120: seen.append(cmd) or Result(cmd, 0, "", ""))
    return seen


def test_shell_sends_one_quoted_device_command(monkeypatch):
    seen = _capture(monkeypatch)
    mod.AdbExecutor("/sdk/adb", "emulator-5554").shell(["am", "start", "--es", "msg", "a b"])
    assert seen[-1] == ["/sdk/adb", "-s", "emulator-5554", "shell", "am start --es msg 'a b'"]


def test_root_shell_wraps_in_su(monkeypatch):
    seen = _capture(monkeypatch)
    mod.AdbExecutor("adb", "s").root_shell(["cat", "/data/data/p/x"])
    assert seen[-1][-1] == "su 0 sh -c 'cat /data/data/p/x'"


def test_deliver_is_paced(monkeypatch):
    _capture(monkeypatch)
    now, slept = [0.0], []

    def sleep(s):
        slept.append(s)
        now[0] += s

    ex = mod.AdbExecutor("adb", "s", min_interval=1.0, sleep=sleep, clock=lambda: now[0])
    ex.deliver(["true"])
    ex.deliver(["true"])
    assert slept == [1.0]


def test_replay_is_copy_pasteable():
    line = mod.AdbExecutor("adb", "s").replay(["am", "start", "--es", "k", "a b"])
    assert shlex.split(line) == ["adb", "shell", "am start --es k 'a b'"]
