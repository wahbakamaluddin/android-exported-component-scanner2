import sys

import pytest

from aecs import proc


def test_run_captures_output_and_logs(tmp_path):
    log = tmp_path / "run.log"
    proc.set_log(log)
    try:
        r = proc.run([sys.executable, "-c", 'import sys; print("hi"); sys.exit(3)'])
    finally:
        proc.set_log(None)
    assert r.out.strip() == "hi"
    assert r.code == 3 and not r.ok
    text = log.read_text()
    assert 'print("hi")' in text and "[exit 3]" in text


def test_missing_tool_raises():
    with pytest.raises(proc.ToolMissing):
        proc.run(["definitely-not-a-tool-aecs"])


def test_timeout_raises():
    with pytest.raises(proc.ProcTimeout):
        proc.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.5)
