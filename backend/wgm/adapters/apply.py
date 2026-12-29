from __future__ import annotations

import subprocess
import threading


class Applier:
    def check(self) -> tuple[int, str]:
        raise NotImplementedError

    def apply(self) -> tuple[int, str]:
        raise NotImplementedError


class NoopApplier(Applier):
    def __init__(self):
        self.calls: list[str] = []
        self.rc = 0

    def check(self) -> tuple[int, str]:
        self.calls.append("check")
        return self.rc, "noop check"

    def apply(self) -> tuple[int, str]:
        self.calls.append("apply")
        return self.rc, "noop apply"


class CommandApplier(Applier):
    """Runs fixed argument lists (no shell), e.g. ssh to a forced command that syncs the WireGuard server."""

    def __init__(self, check: list[str], apply: list[str], timeout: int = 900):
        if not check or not apply:
            raise ValueError("apply.check and apply.apply must be argument lists")
        self.check_cmd, self.apply_cmd, self.timeout = list(check), list(apply), timeout
        self.lock = threading.Lock()

    def _run(self, cmd: list[str]) -> tuple[int, str]:
        with self.lock:
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
            except subprocess.TimeoutExpired:
                return 124, f"timed out after {self.timeout}s"
            except OSError as e:
                return 127, f"cannot run {cmd[0]}: {e.strerror}"
            return p.returncode, (p.stdout + p.stderr)[-20000:]

    def check(self) -> tuple[int, str]:
        return self._run(self.check_cmd)

    def apply(self) -> tuple[int, str]:
        return self._run(self.apply_cmd)


def build(cfg: dict) -> Applier:
    kind = cfg.get("type")
    if kind == "command":
        return CommandApplier(cfg["check"], cfg["apply"], int(cfg.get("timeout_seconds", 900)))
    if kind == "noop":
        return NoopApplier()
    raise ValueError(f"unknown apply.type {kind!r}")
