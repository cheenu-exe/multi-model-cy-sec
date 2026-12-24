"""Fixed executable runner with streaming output caps, process-group timeout and no shell."""

import os
import selectors
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass

from app.config import get_settings


@dataclass
class ToolResult:
    tool: str
    available: bool
    exit_code: int | None
    stdout: str
    stderr: str
    truncated: bool = False
    timed_out: bool = False
    cancelled: bool = False


def run_fixed(tool: str, args: list[str], timeout: int | None = None, cancel_check=None) -> ToolResult:
    executable = shutil.which(tool)
    if not executable:
        return ToolResult(tool, False, None, "", "tool_not_installed")
    settings = get_settings()
    max_out = settings.max_scan_output_bytes
    max_err = min(max_out, 64_000)
    timeout = min(settings.max_scan_seconds, max(1, timeout or settings.max_scan_seconds))
    try:
        proc = subprocess.Popen(
            [executable, *args], shell=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            close_fds=True,
            env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
        )
    except OSError:
        return ToolResult(tool, True, None, "", "execution_error")

    buffers = {proc.stdout: bytearray(), proc.stderr: bytearray()}
    caps = {proc.stdout: max_out, proc.stderr: max_err}
    truncated = False
    timed_out = False
    cancelled = False
    selector = selectors.DefaultSelector()
    for stream in buffers:
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if not cancelled and cancel_check is not None and cancel_check():
                cancelled = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if remaining <= 0 and not timed_out and not cancelled:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            events = selector.select(timeout=max(0.05, min(0.25, max(0, remaining))))
            for key, _ in events:
                stream = key.fileobj
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    stream.close()
                    continue
                buf = buffers[stream]
                cap = caps[stream]
                keep = max(0, cap - len(buf))
                if keep:
                    buf.extend(chunk[:keep])
                if len(chunk) > keep:
                    truncated = True
        proc.wait(timeout=2)
    except Exception:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        raise
    finally:
        selector.close()

    return ToolResult(
        tool=tool, available=True, exit_code=proc.returncode,
        stdout=bytes(buffers[proc.stdout]).decode("utf-8", "replace"),
        stderr=bytes(buffers[proc.stderr]).decode("utf-8", "replace"),
        truncated=truncated, timed_out=timed_out, cancelled=cancelled,
    )
