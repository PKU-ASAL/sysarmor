"""Runtime business dependency inference from connection frequency.

Observes network.connect events from the normalize topic and builds a
stable-connection profile per container. High-frequency, persistent
connections are business dependencies; low-frequency, ephemeral ones are
likely attack indicators. The profile is exposed for two consumers:
  1. planner fill — _fill_block_ips excludes inferred dependencies
  2. scenario context injection — inferred_dependencies in GAS
No environment configuration: everything derives from observation.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class ConnectionPair:
    dst_ip: str
    count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0

    @property
    def is_stable(self) -> bool:
        return self.count >= 5 and (self.last_seen - self.first_seen) >= 60.0


@dataclass
class DependencyProfile:
    """Stable-connection profile for one container."""
    pairs: dict[str, ConnectionPair] = field(default_factory=dict)
    updated_at: float = 0.0

    def stable_ips(self) -> list[str]:
        return [ip for ip, p in self.pairs.items() if p.is_stable]

    def all_observed_ips(self) -> list[str]:
        return list(self.pairs.keys())


class DependencyInference:
    """Rolling-window connection frequency tracker.

    Consumes network.connect events (container_id, dst_ip, ts) and maintains
    per-container connection profiles. Thread-safe; call record() from the
    event loop and snapshot() from the planner.
    """

    def __init__(self, stable_threshold: int = 5, window_seconds: float = 1800.0):
        self._stable_threshold = stable_threshold
        self._window = window_seconds
        self._lock = threading.Lock()
        self._profiles: dict[str, DependencyProfile] = {}

    def record(self, container_id: str, dst_ip: str, timestamp: float | None = None):
        """Record one network.connect observation."""
        ts = timestamp if timestamp is not None else time.time()
        key = container_id[:16] if container_id else "unknown"
        with self._lock:
            profile = self._profiles.setdefault(key, DependencyProfile())
            pair = profile.pairs.setdefault(dst_ip, ConnectionPair(dst_ip))
            pair.count += 1
            pair.last_seen = ts
            if pair.first_seen == 0.0:
                pair.first_seen = ts
            profile.updated_at = ts
            self._evict()

    def _evict(self):
        """Drop observations outside the rolling window."""
        cutoff = time.time() - self._window
        for key in list(self._profiles):
            profile = self._profiles[key]
            if profile.updated_at < cutoff:
                del self._profiles[key]
                continue
            for ip in list(profile.pairs):
                if profile.pairs[ip].last_seen < cutoff:
                    del profile.pairs[ip]

    def stable_ips(self, container_id: str) -> list[str]:
        """IPs with stable connections from the given container."""
        key = container_id[:16] if container_id else ""
        with self._lock:
            profile = self._profiles.get(key)
            return list(profile.stable_ips()) if profile else []

    def snapshot(self) -> dict[str, dict[str, int]]:
        """Full snapshot: {container: {ip: stable(1/0), count, age_s}}."""
        with self._lock:
            now = time.time()
            out = {}
            for key, profile in self._profiles.items():
                out[key] = {
                    ip: {
                        "stable": 1 if p.is_stable else 0,
                        "count": p.count,
                        "age_s": int(now - p.first_seen),
                    }
                    for ip, p in profile.pairs.items()
                }
            return out

    def context_line(self, container_id: str) -> str:
        """Human-readable line for SCENARIO CONTEXT injection."""
        key = container_id[:16] if container_id else ""
        with self._lock:
            profile = self._profiles.get(key)
            if not profile or not profile.pairs:
                return ""
            lines = []
            for ip, p in sorted(profile.pairs.items(), key=lambda x: -x[1].count)[:8]:
                tag = "STABLE-BUSINESS" if p.is_stable else "LOW-FREQ-PIVOT?"
                lines.append(f"  {ip}: {p.count} connections, {tag}")
            return "\n".join(lines)


_singleton: DependencyInference | None = None


def get_inference() -> DependencyInference:
    global _singleton
    if _singleton is None:
        _singleton = DependencyInference()
    return _singleton


class ConnectionEventFeeder:
    """Background thread that feeds network.connect events from the
    normalize topic into the DependencyInference singleton."""

    TOPIC = "sysarmor.data.telemetry.record.normalized.v1"

    def __init__(self, brokers: str = "127.0.0.1:19092"):
        self._brokers = brokers
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="dep-inference")
        self._thread.start()
        print(f"[STAIR] dependency inference feeder started: {self.TOPIC}", flush=True)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _run(self) -> None:
        import sys
        sys.path.insert(0, "/home/hx/RB-Agent-Arena/sysarmor/apps/stair/src")
        from kafka import KafkaConsumer, TopicPartition
        from stair.proto.streaming.v1 import streaming_pb2
        inference = get_inference()
        while not self._stop.is_set():
            try:
                consumer = KafkaConsumer(bootstrap_servers=self._brokers, consumer_timeout_ms=3000)
                tps = [TopicPartition(self.TOPIC, p) for p in sorted(consumer.partitions_for_topic(self.TOPIC))]
                consumer.assign(tps)
                end = consumer.end_offsets(tps)
                for tp in tps:
                    consumer.seek(tp, end[tp])
                while not self._stop.is_set():
                    for msg in consumer:
                        if self._stop.is_set():
                            break
                        try:
                            batch = streaming_pb2.NormalizedTelemetryBatch()
                            batch.ParseFromString(msg.value)
                        except Exception:
                            continue
                        ts = msg.timestamp / 1000.0 if msg.timestamp else time.time()
                        for rec in batch.records:
                            if rec.WhichOneof("payload") != "event":
                                continue
                            event = rec.event
                            if event.behavior != "network.connect":
                                continue
                            cid = event.container_id or event.cgroup or ""
                            sock = event.object.socket_addr if event.object.socket_addr else ""
                            if not cid or not sock:
                                continue
                            dst_ip = sock.rsplit(":", 1)[0] if ":" in sock else sock
                            inference.record(cid, dst_ip, ts)
            except Exception as exc:
                print(f"[STAIR] dep-inference reconnect: {exc}", flush=True)
                self._stop.wait(10)
