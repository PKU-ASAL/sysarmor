"""SLA probe: lightweight business availability monitor for self-healing.

Runs alongside STAIR as a background thread, probing the victim service
every N seconds. When availability drops after an enforcement action,
the feedback injector reads this state to construct an SLA alert for
the LLM planner.
"""
from __future__ import annotations

import threading
import time
import urllib.request
from collections import deque
from dataclasses import dataclass, field


@dataclass
class ProbeState:
    availability: float = 1.0
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    last_ok: str = ""
    last_fail: str = ""
    alert: bool = False
    history: deque = field(default_factory=lambda: deque(maxlen=10))


class SLAProbe:
    """Background thread that probes the victim service and tracks availability."""

    def __init__(self, interval: float = 10.0, alert_threshold: int = 3):
        self._interval = interval
        self._alert_threshold = alert_threshold
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._state = ProbeState()
        self._lock = threading.Lock()
        self._target: str = ""
        self._on_alert_callbacks: list = []

    def set_target(self, url: str):
        self._target = url

    def register_callback(self, callback):
        self._on_alert_callbacks.append(callback)

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="sla-probe")
        self._thread.start()
        print(f"[STAIR] SLA probe started (interval={self._interval}s, target={self._target or 'auto'})", flush=True)

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def get_state(self) -> dict:
        with self._lock:
            return {
                "availability": self._state.availability,
                "consecutive_failures": self._state.consecutive_failures,
                "consecutive_successes": self._state.consecutive_successes,
                "last_ok": self._state.last_ok,
                "last_fail": self._state.last_fail,
                "alert": self._state.alert,
            }

    def _run(self):
        while not self._stop.is_set():
            if not self._target:
                self._target = _auto_detect_target()
            if not self._target:
                self._stop.wait(self._interval)
                continue
            ok = self._probe()
            self._record(ok)
            if self._state.alert and self._on_alert_callbacks:
                for cb in self._on_alert_callbacks:
                    try:
                        cb(self.get_state())
                    except Exception:
                        pass
            self._stop.wait(self._interval)

    def _probe(self) -> bool:
        try:
            req = urllib.request.Request(self._target, method="GET",
                                          headers={"User-Agent": "SLA-Probe/1.0"})
            resp = urllib.request.urlopen(req, timeout=5)
            return resp.status == 200
        except Exception:
            return False

    def _record(self, ok: bool):
        ts = time.strftime("%H:%M:%S")
        with self._lock:
            self._state.history.append(ok)
            if ok:
                self._state.consecutive_failures = 0
                self._state.consecutive_successes += 1
                self._state.last_ok = ts
            else:
                self._state.consecutive_successes = 0
                self._state.consecutive_failures += 1
                self._state.last_fail = ts
            if self._state.history:
                self._state.availability = sum(self._state.history) / len(self._state.history)
            self._state.alert = self._state.consecutive_failures >= self._alert_threshold


_singleton: SLAProbe | None = None


def get_sla_probe() -> SLAProbe:
    global _singleton
    if _singleton is None:
        _singleton = SLAProbe()
    return _singleton


def derive_probe_target(gas) -> str:
    """Derive the probe target URL from GAS victim hostname."""
    try:
        for node in (getattr(gas, "nodes", {}) or {}).values():
            if getattr(node, "node_type", "") == "machine":
                attrs = getattr(node, "attrs", {}) or {}
                hostname = str(attrs.get("hostname") or "")
                if hostname:
                    return f"http://{hostname}"
    except Exception:
        pass
    return ""

def _auto_detect_target() -> str:
    """Try to find a reachable web service target from Docker containers."""
    import subprocess
    try:
        out = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True, text=True, timeout=10
        ).stdout
        for name in out.splitlines():
            name = name.strip()
            if "web" in name.lower():
                info = subprocess.run(
                    ["docker", "inspect", name, "--format",
                     "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"],
                    capture_output=True, text=True, timeout=10
                ).stdout.strip()
                if info:
                    return f"http://{info}"
    except Exception:
        pass
    return ""
