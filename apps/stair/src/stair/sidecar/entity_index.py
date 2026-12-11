"""Runtime index: process stable_id -> {container_id, binary}.

The Flink pipeline emits Incidents whose conclusion entities are hex
process stable IDs with no container information, while the normalized
telemetry stream carries both fields on every record. This module keeps
a rolling window of that mapping so STAIR can resolve an Incident's
victim container instead of guessing (R9 postmortem: all actions targeted
the wrong container because of a hardcoded fallback).
"""
from __future__ import annotations

import subprocess
import threading
import time

_TTL_SECONDS = 4 * 3600
_TOPIC = "sysarmor.data.telemetry.record.normalized.v1"
_MAX_ENTRIES = 20000


class EntityIndex:
    """Thread-safe stable_id -> (container_id, binary) lookup with TTL eviction."""

    def __init__(self, ttl_seconds: float = _TTL_SECONDS) -> None:
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[str, str, float]] = {}

    def record(self, stable_id: str, container_id: str, binary: str, ts: float) -> None:
        if not stable_id or not container_id:
            return
        with self._lock:
            if len(self._entries) >= _MAX_ENTRIES:
                self._evict_locked()
            self._entries[stable_id] = (container_id, binary, ts)

    def _evict_locked(self) -> None:
        cutoff = time.time() - self._ttl
        stale = [k for k, (_, _, ts) in self._entries.items() if ts < cutoff]
        for k in stale:
            del self._entries[k]
        if len(self._entries) >= _MAX_ENTRIES:
            self._entries.clear()

    def lookup(self, stable_id: str) -> tuple[str, str] | None:
        """Return (container_id, binary) for a stable_id, else None."""
        with self._lock:
            entry = self._entries.get(stable_id)
            if not entry:
                return None
            container_id, binary, ts = entry
            if time.time() - ts > self._ttl:
                del self._entries[stable_id]
                return None
            return container_id, binary

    def container_of(self, stable_id: str) -> str:
        hit = self.lookup(stable_id)
        return hit[0] if hit else ""


_INDEX: EntityIndex | None = None
_INDEX_LOCK = threading.Lock()


def get_entity_index() -> EntityIndex:
    global _INDEX
    with _INDEX_LOCK:
        if _INDEX is None:
            _INDEX = EntityIndex()
        return _INDEX


def container_name(container_id: str) -> str:
    """Resolve a docker container ID prefix to its current name ('' if gone)."""
    if not container_id:
        return ""
    try:
        out = subprocess.run(
            ["docker", "ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}"],
            capture_output=True, text=True, timeout=10,
        ).stdout
        for line in out.splitlines():
            cid, _, name = line.partition(" ")
            if cid.startswith(container_id) or container_id.startswith(cid[:12]):
                return name
    except Exception:
        pass
    return ""


class EntityIndexFeeder:
    """Background thread feeding the index from the normalize topic (latest)."""

    def __init__(self, brokers: str = "127.0.0.1:19092") -> None:
        self._brokers = brokers
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="entity-index")
        self._thread.start()
        print(f"[STAIR] entity index feeder started: {_TOPIC}", flush=True)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _run(self) -> None:
        import sys
        sys.path.insert(0, "/home/hx/RB-Agent-Arena/sysarmor/apps/stair/src")
        from kafka import KafkaConsumer, TopicPartition
        from stair.proto.streaming.v1 import streaming_pb2

        index = get_entity_index()
        replayed = False
        while not self._stop.is_set():
            try:
                consumer = KafkaConsumer(bootstrap_servers=self._brokers, consumer_timeout_ms=3000)
                tps = [TopicPartition(_TOPIC, p) for p in sorted(consumer.partitions_for_topic(_TOPIC))]
                consumer.assign(tps)
                # First connection replays the whole (short-lived) topic so
                # long-running processes — which only appear as subjects
                # days ago or as parents of fresh children — are indexed
                # before the first Incident arrives (cold-start gap found
                # in the first live test). Reconnects then tail live data.
                if replayed:
                    offsets = consumer.end_offsets(tps)
                else:
                    offsets = consumer.beginning_offsets(tps)
                for tp in tps:
                    consumer.seek(tp, offsets[tp])
                replayed = True
                while not self._stop.is_set():
                    for msg in consumer:
                        if self._stop.is_set():
                            break
                        try:
                            batch = streaming_pb2.NormalizedTelemetryBatch()
                            batch.ParseFromString(msg.value)
                        except Exception:
                            continue
                        ts = time.time()
                        for rec in batch.records:
                            if rec.WhichOneof("payload") != "event":
                                continue
                            event = rec.event
                            stable_id = event.subject_proc.stable_id
                            cid = event.container_id
                            if stable_id and cid:
                                index.record(stable_id, cid, event.subject_proc.binary, ts)
                            # Index the parent too: long-running parents
                            # (e.g. a java server spawning a shell) are the
                            # usual conclusion entities but rarely appear
                            # as subjects themselves.
                            parent_id = event.parent_stable_id
                            if parent_id and cid and parent_id != stable_id:
                                index.record(parent_id, cid, "", ts)
            except Exception as exc:
                print(f"[STAIR] entity-index reconnect: {exc}", flush=True)
                self._stop.wait(10)
