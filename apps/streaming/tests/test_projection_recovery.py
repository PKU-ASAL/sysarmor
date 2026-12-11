import json
import unittest
from unittest.mock import patch

from packages.contracts.proto.signal.v1 import signal_pb2
from packages.contracts.proto.streaming.v1 import streaming_pb2
from streaming.jobs.projection import ProjectionFunction
from streaming.projection.opensearch import OpenSearchProjector
from streaming.projection.transform import project_artifact
from tests.test_detection_function import RuntimeContext


def artifact(identity='signal-a'):
    return streaming_pb2.AnalysisArtifact(
        schema_version='sysarmor.analysis.artifact/v1', tenant_id='tenant-a',
        analysis_scope_key='agent-a',
        context=streaming_pb2.RecordContext(tenant_id='tenant-a', agent_id='agent-a'),
        signal=signal_pb2.Signal(id=identity),
    ).SerializeToString()


class Response:
    status = 200

    def __init__(self, statuses):
        self.statuses = statuses

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self):
        return json.dumps({'errors': any(s >= 300 for s in self.statuses),
                           'items': [{'index': {'status': s}} for s in self.statuses]}).encode()


class TimerContext:
    def __init__(self):
        self.timers = set()

    def timer_service(self):
        return self

    def current_processing_time(self):
        return 100

    def register_processing_time_timer(self, value):
        self.timers.add(value)

    def delete_processing_time_timer(self, value):
        self.timers.discard(value)


class Writer:
    def __init__(self):
        self.batches = []
        self.error = None

    def write_batch(self, documents):
        if self.error:
            raise self.error
        self.batches.append(list(documents))
        return [None] * len(documents)


class ProjectionRecoveryTest(unittest.TestCase):
    def test_bulk_partial_failure_is_not_success(self):
        writer = OpenSearchProjector('http://unused')
        with patch('streaming.projection.opensearch.urlopen', return_value=Response([201, 429])):
            with self.assertRaises(RuntimeError):
                writer.write_batch([project_artifact(artifact('a')), project_artifact(artifact('b'))])

    def test_timeout_propagates_for_state_recovery(self):
        writer = OpenSearchProjector('http://unused')
        with patch('streaming.projection.opensearch.urlopen', side_effect=TimeoutError('timeout')):
            with self.assertRaises(RuntimeError):
                writer.write_batch([project_artifact(artifact())])

    def test_permanent_failure_returns_per_document_reason(self):
        writer = OpenSearchProjector('http://unused')
        with patch('streaming.projection.opensearch.urlopen', return_value=Response([201, 400])):
            results = writer.write_batch([project_artifact(artifact('a')), project_artifact(artifact('b'))])
        self.assertIsNone(results[0])
        self.assertIn('400', results[1])

    def test_unconfirmed_batch_survives_operator_restore(self):
        runtime, context, writer = RuntimeContext(), TimerContext(), Writer()
        function = ProjectionFunction(writer)
        function.open(runtime)
        self.assertEqual([], list(function.process_element(artifact(), context)))
        self.assertFalse(writer.batches)
        restored = ProjectionFunction(writer)
        restored.open(runtime)
        output = list(restored.on_timer(next(iter(context.timers)), context))
        self.assertEqual(1, len(writer.batches[0]))
        self.assertEqual(1, sum(isinstance(value, bytes) for value in output))
        self.assertFalse(runtime._list_state('projection-pending').values)

    def test_failed_flush_keeps_pending_and_emits_no_success(self):
        runtime, context, writer = RuntimeContext(), TimerContext(), Writer()
        function = ProjectionFunction(writer)
        function.open(runtime)
        list(function.process_element(artifact(), context))
        writer.error = RuntimeError('retryable')
        with self.assertRaises(RuntimeError):
            list(function.on_timer(next(iter(context.timers)), context))
        self.assertEqual(1, len(runtime._list_state('projection-pending').values))

    def test_count_limit_flushes_as_batch(self):
        runtime, context, writer = RuntimeContext(), TimerContext(), Writer()
        function = ProjectionFunction(writer, batch_size=2)
        function.open(runtime)
        list(function.process_element(artifact('a'), context))
        output = list(function.process_element(artifact('b'), context))
        self.assertEqual(2, len(writer.batches[0]))
        self.assertEqual(2, sum(isinstance(value, bytes) for value in output))
        self.assertFalse(context.timers)


class ProjectionBoundsTest(unittest.TestCase):
    def test_single_oversized_document_has_explicit_failure_without_retry(self):
        runtime, context, writer = RuntimeContext(), TimerContext(), Writer()
        function = ProjectionFunction(writer, max_bytes=10)
        function.open(runtime)
        output = list(function.process_element(artifact(), context))
        self.assertFalse(writer.batches)
        self.assertFalse(runtime._list_state('projection-pending').values)
        self.assertEqual('projection_document_too_large',
                         streaming_pb2.ProjectionFailure.FromString(output[0][1]).reason_code)

    def test_missing_index_is_retryable(self):
        writer = OpenSearchProjector('http://unused')
        response = Response([404])
        with patch('streaming.projection.opensearch.urlopen', return_value=response):
            with self.assertRaises(RuntimeError):
                writer.write_batch([project_artifact(artifact())])


class ProjectionBatchingTest(unittest.TestCase):
    def test_projection_keys_are_bounded_for_many_quiet_agents(self):
        from streaming.jobs.projection import projection_key
        keys = set()
        for index in range(1000):
            value = streaming_pb2.AnalysisArtifact.FromString(artifact())
            value.analysis_scope_key = f'agent-{index}'
            keys.add(projection_key(value.SerializeToString()))
        self.assertLessEqual(len(keys), 32)
        self.assertGreater(len(keys), 1)

    def test_byte_limit_flushes_previous_batch_without_losing_current(self):
        from streaming.projection.opensearch import bulk_entry
        size = len(bulk_entry(project_artifact(artifact('a'))))
        runtime, context, writer = RuntimeContext(), TimerContext(), Writer()
        function = ProjectionFunction(writer, max_bytes=size + 1)
        function.open(runtime)
        list(function.process_element(artifact('a'), context))
        list(function.process_element(artifact('b'), context))
        self.assertEqual(1, len(writer.batches))
        self.assertEqual('a', json.loads(writer.batches[0][0])['id'])
        list(function.on_timer(next(iter(context.timers)), context))
        self.assertEqual('b', json.loads(writer.batches[1][0])['id'])

    def test_permanent_failure_is_not_emitted_as_confirmed_document(self):
        runtime, context, writer = RuntimeContext(), TimerContext(), Writer()
        writer.write_batch = lambda documents: ['mapping error']
        function = ProjectionFunction(writer, batch_size=1)
        function.open(runtime)
        output = list(function.process_element(artifact(), context))
        self.assertFalse(any(isinstance(value, bytes) for value in output))
        self.assertEqual('permanent_projection',
                         streaming_pb2.ProjectionFailure.FromString(output[0][1]).reason_code)
