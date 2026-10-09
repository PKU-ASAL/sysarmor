import json
import pickle
import unittest
from unittest.mock import patch

from packages.contracts.proto.incident.v1 import incident_pb2
from packages.contracts.proto.signal.v1 import signal_pb2
from packages.contracts.proto.streaming.v1 import streaming_pb2
from streaming.projection.transform import project_artifact
from streaming.projection.opensearch import OpenSearchProjector
from streaming.jobs.projection import ProjectionFunction
from tests.test_projection_recovery import Response, artifact


class ProjectionTest(unittest.TestCase):
    def test_projector_serialization_has_no_background_thread_or_pending_queue(self):
        writer = pickle.loads(pickle.dumps(OpenSearchProjector('http://localhost:9200')))
        self.assertEqual('http://localhost:9200', writer._base_url)
        self.assertFalse(hasattr(writer, '_thread'))
        self.assertFalse(hasattr(writer, '_batch'))

    def test_batch_contains_each_document_once(self):
        writer = OpenSearchProjector('http://localhost:9200')
        documents = [project_artifact(artifact('a')), project_artifact(artifact('b'))]
        with patch('streaming.projection.opensearch.urlopen', return_value=Response([201, 200])) as send:
            self.assertEqual([None, None], writer.write_batch(documents))
        lines = send.call_args.args[0].data.splitlines()
        self.assertEqual(4, len(lines))
        self.assertEqual({'a', 'b'}, {json.loads(lines[i])['id'] for i in (1, 3)})

    def test_projection_function_reports_processed_records(self):
        self.assertEqual({'processed_records': 0}, ProjectionFunction().metrics())

    def test_invalid_artifact_goes_to_projection_failure_side_output(self):
        output = list(ProjectionFunction().process_element(
            streaming_pb2.AnalysisArtifact(
                schema_version="sysarmor.analysis.artifact/v1",
                tenant_id="tenant-a",
            ).SerializeToString(),
            None,
        ))

        tag, value = output[0]
        failure = streaming_pb2.ProjectionFailure.FromString(value)
        self.assertEqual("invalid_analysis_artifact", failure.reason_code)
        self.assertFalse(failure.retryable)

    def test_incident_projection_is_json_document_with_scope_identity(self):
        artifact = streaming_pb2.AnalysisArtifact(
            schema_version="sysarmor.analysis.artifact/v1",
            tenant_id="tenant-a",
            analysis_scope_key="scope-a",
            observed_at_unix_nano=100,
            incident=incident_pb2.Incident(id="incident-a"),
        )

        document = project_artifact(artifact.SerializeToString()).decode()

        self.assertIn('"id":"incident-a"', document)
        self.assertIn('"tenant_id":"tenant-a"', document)
        self.assertIn('"projection_kind":"incident"', document)

    def test_signal_projection_keeps_stream_correlation_identity(self):
        artifact = streaming_pb2.AnalysisArtifact(
            schema_version="sysarmor.analysis.artifact/v1",
            tenant_id="tenant-a",
            context=streaming_pb2.RecordContext(
                agent_id="agent-a", batch_id="batch-a", record_sequence=17,
            ),
            signal=signal_pb2.Signal(
                id="candidate-a", event_refs=["event-a"],
                entities=[signal_pb2.EntityRef(kind="process", key="process-a", role="subject")],
            ),
        )

        document = project_artifact(artifact.SerializeToString()).decode()

        for expected in ('"agent_id":"agent-a"', '"batch_id":"batch-a"', '"subject_id":"process-a"', '"trigger_event_id":"event-a"', '"event_sequence":17'):
            self.assertIn(expected, document)


if __name__ == "__main__":
    unittest.main()
