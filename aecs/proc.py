from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path


class ToolMissing(RuntimeError):
    pass


class ProcTimeout(RuntimeError):
    pass


@dataclass
class Result:
    cmd: list[str]
    code: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.code == 0


_log_path: Path | None = None
_MAX_LOGGED = 4000


def set_log(path: Path | None) -> None:
    global _log_path
    _log_path = path


def _log(entry: str) -> None:
    if _log_path is not None:
        with _log_path.open("a", encoding="utf-8") as f:
            f.write(entry)


def _trunc(text: str) -> str:
    if len(text) <= _MAX_LOGGED:
        return text
    return text[:_MAX_LOGGED] + f"\n... [{len(text) - _MAX_LOGGED} more chars]\n"


def run(cmd: list[str], timeout: float = 120, cwd: Path | None = None) -> Result:
    line = shlex.join(cmd)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                           timeout=timeout, cwd=cwd)
    except FileNotFoundError as e:
        _log(f"$ {line}\n!! tool not found\n\n")
        raise ToolMissing(cmd[0]) from e
    except subprocess.TimeoutExpired as e:
        _log(f"$ {line}\n!! timed out after {timeout}s\n\n")
        raise ProcTimeout(f"timed out after {timeout}s: {line}") from e
    _log(f"$ {line}\n[exit {p.returncode}]\n{_trunc(p.stdout)}{_trunc(p.stderr)}\n")
    return Result(cmd, p.returncode, p.stdout, p.stderr)
