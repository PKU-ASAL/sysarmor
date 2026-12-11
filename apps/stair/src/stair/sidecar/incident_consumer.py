"""Kafka consumer for sysarmor AnalysisArtifact events.

Consumes from the streaming detection artifact topic, filters for
Incident payloads, and converts them to protojson dicts for the
STAIR sidecar.

The streaming pipeline already publishes AnalysisArtifact protobuf
messages to Kafka topic ``sysarmor.data.detection.artifact.analyzed.v1``.
Each artifact has a ``payload`` oneof (signal | incident | event).
This consumer extracts only the incident payloads.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from typing import Any, Callable

from google.protobuf.json_format import MessageToDict

from stair.proto.streaming.v1 import streaming_pb2

logger = logging.getLogger(__name__)

DEFAULT_TOPIC = "sysarmor.data.detection.artifact.analyzed.v1"
DEFAULT_GROUP = "stair-sidecar"
HEARTBEAT_PATH = "/home/hx/exercise-data/stair-heartbeat"


def touch_heartbeat() -> None:
    """Mark STAIR progress so the keeper watchdog can detect hangs."""
    try:
        with open(HEARTBEAT_PATH, "w", encoding="utf-8") as handle:
            handle.write(str(time.time()))
    except OSError:
        pass


class IncidentConsumer:
    """Consume Incident events from Kafka and invoke a callback."""

    def __init__(
        self,
        brokers: str,
        callback: Callable[[dict[str, Any]], None],
        topic: str = DEFAULT_TOPIC,
        group_id: str = DEFAULT_GROUP,
        auto_offset_reset: str = "latest",
    ) -> None:
        self._brokers = brokers
        self._callback = callback
        self._topic = topic
        self._group_id = group_id
        self._auto_offset_reset = auto_offset_reset
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    def start(self) -> None:
        """Start consuming in a background thread."""
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        logger.info("IncidentConsumer started: brokers=%s topic=%s group=%s", self._brokers, self._topic, self._group_id)

    def stop(self) -> None:
        """Signal the consumer to stop."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)
        logger.info("IncidentConsumer stopped")

    def _run(self) -> None:
        from kafka import KafkaConsumer

        consumer = KafkaConsumer(
            self._topic,
            bootstrap_servers=self._brokers,
            group_id=self._group_id,
            auto_offset_reset=self._auto_offset_reset,
            enable_auto_commit=False,
            consumer_timeout_ms=1000,
            # The incident callback runs a multi-step response loop that
            # blocks far longer than kafka-python's default 5-minute
            # max_poll_interval; being kicked out of the group mid-loop
            # turned into an infinite rebalance/redelivery cycle. Allow a
            # full 10-step response (~40min with pro planning) between
            # polls so the post-processing commit can succeed.
            max_poll_interval_ms=2700000,
        )
        logger.info("Kafka consumer connected: %s", self._brokers)
        # Poll-based loop: an empty poll still touches the heartbeat so the
        # keeper watchdog sees a healthy idle consumer (D40: the old
        # blocking iterator never touched while waiting, so an idle STAIR
        # was killed every 480s).
        while not self._stop.is_set():
            polled = consumer.poll(timeout_ms=30000)
            touch_heartbeat()
            for tp_records in polled.values():
                for record in tp_records:
                    if self._stop.is_set():
                        break
                    touch_heartbeat()
                    if not self._process_record(record.value):
                        # Do not commit past an incident we failed to handle:
                        # leaving the offset uncommitted replays it on restart
                        # instead of dropping it silently.
                        logger.error(
                            "stopping consumer after unhandled incident at offset %s/%s",
                            record.topic, record.offset,
                        )
                        self._stop.set()
                        consumer.close()
                        return
                    self._commit(consumer)
        consumer.close()
        logger.info("Kafka consumer closed")

    def _commit(self, consumer: Any) -> None:
        """Commit the consumed offset only after the incident is fully
        processed, so a crash replays the incident at most once instead of
        looping forever (the old auto-commit never advanced while the
        response callback blocked)."""
        try:
            consumer.commit()
        except Exception as exc:
            logger.warning("kafka commit after incident failed: %s", exc)

    def _process_record(self, raw: bytes) -> bool:
        """Deserialize AnalysisArtifact and dispatch Incident payloads.

        Returns False when the incident callback failed; the caller must not
        commit that offset so the incident is redelivered rather than lost.
        """
        try:
            artifact = streaming_pb2.AnalysisArtifact()
            artifact.ParseFromString(raw)
        except Exception as exc:
            logger.warning("failed to parse AnalysisArtifact (%d bytes): %s", len(raw), exc)
            return True
        payload_type = artifact.WhichOneof("payload")
        if payload_type != "incident":
            return True
        incident = artifact.incident
        incident_dict = MessageToDict(
            incident,
            preserving_proto_field_name=False,
            always_print_fields_with_no_presence=False,
        )
        logger.info("Incident received: id=%s severity=%d", incident_dict.get("id", ""), incident_dict.get("severity", 0))
        try:
            self._callback(incident_dict)
        except Exception as exc:
            logger.error("callback failed for incident %s: %s", incident_dict.get("id", ""), exc)
            return False
        return True
