from __future__ import annotations

import math
import shlex
import time
from typing import Protocol

from aecs.proc import Result, run


class Executor(Protocol):
    def shell(self, args: list[str], timeout: float = 60) -> Result: ...
    def root_shell(self, args: list[str], timeout: float = 60) -> Result: ...
    def deliver(self, args: list[str], timeout: float = 60) -> Result: ...
    def adb(self, args: list[str], timeout: float = 120) -> Result: ...
    def replay(self, args: list[str]) -> str: ...


class AdbExecutor:
    """adb-backed Executor.

    shell(): read-only commands as uid 2000. root_shell(): evidence reads through `su 0`.
    deliver(): payload commands as uid 2000, paced by min_interval seconds.
    """

    def __init__(self, adb_path: str, serial: str, min_interval: float = 1.0,
                 sleep=time.sleep, clock=time.monotonic):
        self.adb_path = adb_path
        self.serial = serial
        self.min_interval = min_interval
        self._sleep = sleep
        self._clock = clock
        self._last = -math.inf

    def adb(self, args: list[str], timeout: float = 120) -> Result:
        return run([self.adb_path, "-s", self.serial, *args], timeout=timeout)

    def shell(self, args: list[str], timeout: float = 60) -> Result:
        return self.adb(["shell", shlex.join(args)], timeout)

    def root_shell(self, args: list[str], timeout: float = 60) -> Result:
        return self.shell(["su", "0", "sh", "-c", shlex.join(args)], timeout)

    def deliver(self, args: list[str], timeout: float = 60) -> Result:
        wait = self._last + self.min_interval - self._clock()
        if wait > 0:
            self._sleep(wait)
        try:
            return self.shell(args, timeout)
        finally:
            self._last = self._clock()

    def replay(self, args: list[str]) -> str:
        return "adb shell " + shlex.quote(shlex.join(args))
