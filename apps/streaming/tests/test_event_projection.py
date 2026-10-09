import json
import unittest

from packages.contracts.proto.streaming.v1 import streaming_pb2
from streaming.projection.transform import project_artifact
from streaming.projection.opensearch import bulk_entry
from tests.test_detection_state import event_record


def artifact(tenant='tenant-a', agent='agent-a'):
    record = event_record('scope-a', 'policy-a', 7, 1_000_000_123, 'event-a')
    record.context.tenant_id, record.context.agent_id = tenant, agent
    record.event.tenant_id = tenant
    return streaming_pb2.AnalysisArtifact(
        schema_version='sysarmor.analysis.artifact/v1', tenant_id=tenant,
        analysis_scope_key='scope-a', context=record.context, event=record.event,
    )


class EventProjectionTest(unittest.TestCase):
    def test_event_document_has_original_identity_and_search_time(self):
        document = json.loads(project_artifact(artifact().SerializeToString()))
        self.assertEqual('event-a', document['id'])
        self.assertEqual('agent-a', document['agent_id'])
        self.assertEqual('1970-01-01T00:00:01.000000123Z', document['@timestamp'])
        self.assertEqual('process.exec', document['behavior'])
        self.assertEqual('event', document['projection_kind'])

    def test_storage_id_is_stable_and_isolated_by_tenant_and_agent(self):
        def key(value):
            doc = project_artifact(value.SerializeToString())
            action = json.loads(bulk_entry(doc).splitlines()[0])['index']
            self.assertEqual('sysarmor-events-write', action['_index'])
            return action['_id']
        self.assertEqual(key(artifact()), key(artifact()))
        self.assertNotEqual(key(artifact()), key(artifact('tenant-b')))
        self.assertNotEqual(key(artifact()), key(artifact(agent='agent-b')))

    def test_mismatched_event_tenant_is_rejected(self):
        value = artifact()
        value.event.tenant_id = 'other'
        with self.assertRaises(ValueError):
            project_artifact(value.SerializeToString())
