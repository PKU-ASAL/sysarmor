"""SLA watchdog: last-resort auto-rollback when business stays down.

If the probe reports consecutive failures exceeding the timeout AND
there are active enforcement policies, the watchdog automatically
cleans them. This guarantees recovery even when the LLM fails to
self-correct via the SLA feedback loop.
"""
from __future__ import annotations

import subprocess
import threading
import time


CLEAN_SCRIPT = "/home/hx/RB-Agent-Arena/scripts/clean-enforce.sh"
TETRA = "/var/lib/sysbox/host-agents/76263fca/tetra.sh"


class SLAWatchdog:
    """Background thread: if business stays down too long, roll back enforcement."""

    def __init__(self, timeout_failures: int = 12, check_interval: float = 10.0):
        self._timeout = timeout_failures  # ~120s at 10s interval
        self._interval = check_interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._rollback_count = 0

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="sla-watchdog")
        self._thread.start()
        print(f"[STAIR] SLA watchdog started (timeout={self._timeout} failures)", flush=True)

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    @property
    def rollback_count(self) -> int:
        return self._rollback_count

    def _run(self):
        from stair.sidecar.sla_probe import get_sla_probe
        probe = get_sla_probe()
        while not self._stop.is_set():
            state = probe.get_state()
            if state.get("consecutive_failures", 0) >= self._timeout:
                if self._has_active_enforcement():
                    self._rollback()
                    self._rollback_count += 1
            self._stop.wait(self._interval)

    def _has_active_enforcement(self) -> bool:
        try:
            ipt = subprocess.run(
                ["sudo", "iptables", "-S"], capture_output=True, text=True, timeout=10
            ).stdout
            if "LLM4PB-HOST" in ipt:
                return True
            tetra = subprocess.run(
                ["sudo", TETRA, "tracingpolicy", "list"],
                capture_output=True, text=True, timeout=15
            ).stdout
            return "stair-enforce" in tetra
        except Exception:
            return False

    def _rollback(self):
        ts = time.strftime("%H:%M:%S")
        print(f"[STAIR] SLA WATCHDOG: auto-rollback at {ts} (business down too long)", flush=True)
        try:
            subprocess.run(
                ["sudo", "bash", CLEAN_SCRIPT],
                capture_output=True, timeout=60
            )
            print(f"[STAIR] SLA WATCHDOG: enforcement cleaned at {time.strftime('%H:%M:%S')}", flush=True)
        except Exception as exc:
            print(f"[STAIR] SLA WATCHDOG: rollback failed: {exc}", flush=True)


_singleton: SLAWatchdog | None = None


def get_sla_watchdog() -> SLAWatchdog:
    global _singleton
    if _singleton is None:
        _singleton = SLAWatchdog()
    return _singleton
