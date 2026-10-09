"""Checkpoint pending artifacts; acknowledge documents only after bulk confirmation."""

import json
import hashlib

from google.protobuf.message import DecodeError
from pyflink.common import Types
from pyflink.datastream import KeyedProcessFunction, OutputTag
from pyflink.datastream.state import ListStateDescriptor, ValueStateDescriptor

from streaming.projection.opensearch import bulk_entry
from streaming.projection.transform import project_artifact
from packages.contracts.proto.streaming.v1 import streaming_pb2


JOB_NAME = 'sysarmor-projection-v1'
BYTE_ARRAY = Types.PRIMITIVE_ARRAY(Types.BYTE())
FAILURE_TAG = OutputTag('projection-failures', BYTE_ARRAY)
METRICS_TAG = OutputTag('projection-metrics', BYTE_ARRAY)
PENDING = ListStateDescriptor('projection-pending', BYTE_ARRAY)
COUNT = ValueStateDescriptor('projection-count', Types.LONG())
SIZE = ValueStateDescriptor('projection-bytes', Types.LONG())
TIMER = ValueStateDescriptor('projection-timer', Types.LONG())
PROJECTION_BUCKETS = 32


class ProjectionFunction(KeyedProcessFunction):
    def __init__(self, projector=None, batch_size=100, max_bytes=1_048_576, interval_ms=500):
        if min(batch_size, max_bytes, interval_ms) <= 0:
            raise ValueError('projection batch limits must be positive')
        self._projector = projector
        self._batch_size, self._max_bytes, self._interval_ms = batch_size, max_bytes, interval_ms
        self._processed = 0

    def open(self, runtime_context):
        self._pending = runtime_context.get_list_state(PENDING)
        self._count = runtime_context.get_state(COUNT)
        self._size = runtime_context.get_state(SIZE)
        self._timer = runtime_context.get_state(TIMER)

    def process_element(self, value, ctx):
        raw = bytes(value)
        artifact = streaming_pb2.AnalysisArtifact()
        try:
            artifact.ParseFromString(raw)
            document = project_artifact(raw)
            size = len(bulk_entry(document))
        except (ValueError, DecodeError) as error:
            yield FAILURE_TAG, _failure(artifact, 'invalid_analysis_artifact', str(error))
            return
        if size > self._max_bytes:
            yield FAILURE_TAG, _failure(artifact, 'projection_document_too_large',
                                        f'encoded bulk entry {size} exceeds {self._max_bytes} bytes')
            return
        if self._size.value() and self._size.value() + size > self._max_bytes:
            yield from self._flush(ctx)
        self._pending.add(raw)
        self._count.update((self._count.value() or 0) + 1)
        self._size.update((self._size.value() or 0) + size)
        if self._count.value() >= self._batch_size or self._size.value() >= self._max_bytes:
            yield from self._flush(ctx)
        elif not self._timer.value():
            deadline = ctx.timer_service().current_processing_time() + self._interval_ms
            self._timer.update(deadline)
            ctx.timer_service().register_processing_time_timer(deadline)

    def on_timer(self, timestamp, ctx):
        if self._timer.value() == timestamp:
            yield from self._flush(ctx)

    def _flush(self, ctx):
        pending = [bytes(value) for value in self._pending.get()]
        if not pending:
            return
        if self._projector is None:
            raise RuntimeError('projection requires a bulk writer')
        documents = [project_artifact(value) for value in pending]
        results = self._projector.write_batch(documents)
        if len(results) != len(documents):
            raise RuntimeError('projection result count does not match batch')
        # Pending inputs remain checkpointed until every item has a durable outcome.
        for raw, document, error in zip(pending, documents, results):
            if error is not None:
                artifact = streaming_pb2.AnalysisArtifact.FromString(raw)
                yield FAILURE_TAG, _failure(artifact, 'permanent_projection', error)
            else:
                self._processed += 1
                yield document
        yield METRICS_TAG, json.dumps({
            'job': JOB_NAME, 'projection_batch_size': len(documents),
            'confirmed_documents': sum(error is None for error in results),
            'failed_documents': sum(error is not None for error in results),
            'processed_records': self._processed,
        }, sort_keys=True).encode()
        self._pending.update([])
        self._count.clear()
        self._size.clear()
        if self._timer.value():
            ctx.timer_service().delete_processing_time_timer(self._timer.value())
        self._timer.clear()

    def metrics(self):
        return {'processed_records': self._processed}


def projection_key(value):
    try:
        artifact = streaming_pb2.AnalysisArtifact.FromString(bytes(value))
    except DecodeError:
        return 'invalid'
    identity = json.dumps([artifact.tenant_id, artifact.analysis_scope_key], separators=(',', ':'))
    # Fixed buckets share batches across quiet agents and survive parallelism changes.
    return str(int.from_bytes(hashlib.sha256(identity.encode()).digest()[:8], 'big') % PROJECTION_BUCKETS)


def _failure(artifact, reason, message):
    return streaming_pb2.ProjectionFailure(
        artifact=artifact, reason_code=reason, message=message, retryable=False,
    ).SerializeToString()
