from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer

from aecs import runner
from aecs.device.emulator import DeviceError
from aecs.doctor import run_checks
from aecs.proc import ProcTimeout, ToolMissing
from aecs.static.decompile import DecompileError

app = typer.Typer(no_args_is_help=True, add_completion=False,
                  help="Scan an APK's exported components and try to exploit them on an emulator.")


@app.command()
def scan(
    apk: Annotated[Path, typer.Argument(exists=True, help="APK file, or a directory of split APKs")],
    device: Annotated[Optional[str], typer.Option("--device", "-s", help="adb serial")] = None,
    avd: Annotated[Optional[str], typer.Option(help="boot this AVD if no emulator is running")] = None,
    no_exploit: Annotated[bool, typer.Option("--no-exploit", help="static analysis only")] = False,
    allow_writes: Annotated[bool, typer.Option(
        "--allow-writes", help="allow inserting and deleting one marker row per provider")] = False,
    canary_url: Annotated[Optional[str], typer.Option(help="URL you control, for WebView checks")] = None,
    out: Annotated[Path, typer.Option(help="results directory")] = Path("results"),
    work: Annotated[Path, typer.Option(help="decompilation cache")] = Path(".aecs-cache"),
    i_own_this_device: Annotated[bool, typer.Option(
        "--i-own-this-device", help="allow exploitation on a device that is not an emulator")] = False,
) -> None:
    """Decompile APK, detect exported-component issues, and (unless --no-exploit) try them on a device."""
    cfg = runner.ScanConfig(apk=apk, out=out, work=work, device=device, avd=avd,
                            exploit=not no_exploit, allow_writes=allow_writes,
                            canary_url=canary_url, own_device=i_own_this_device)
    try:
        run_dir = runner.scan(cfg)
    except (ToolMissing, DeviceError, DecompileError, ProcTimeout, ValueError) as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(2)
    except Exception as e:
        first = (str(e).splitlines() or [type(e).__name__])[0]
        typer.echo(f"error: {first} (see run.log)", err=True)
        raise typer.Exit(2)
    typer.echo(f"results: {run_dir}")


@app.command()
def doctor(
    no_exploit: Annotated[bool, typer.Option("--no-exploit", help="only check what static analysis needs")] = False,
) -> None:
    """Check that the tools aecs needs are installed."""
    checks = run_checks(no_exploit)
    for c in checks:
        typer.echo(f"[{'ok' if c.ok else 'missing'}] {c.name}: {c.detail}")
    raise typer.Exit(0 if all(c.ok for c in checks) else 1)
