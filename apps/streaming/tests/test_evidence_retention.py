import unittest
from unittest.mock import patch

from packages.contracts.proto.signal.v1 import signal_pb2
from streaming.detection import state as module
from tests.test_detection_state import (
    causal_records, detection_policy, event_record, policy_key, signal_record,
)


def events(results):
    return [artifact for result in results for artifact in result.artifacts
            if artifact.WhichOneof('payload') == 'event']


class EvidenceRetentionTest(unittest.TestCase):
    def setUp(self):
        self.state = module.DetectionState()
        self.policy = detection_policy('tenant-a', 'policy-a', 7, state_retention_ns=10000)
        self.policies = {policy_key(self.policy): self.policy}

    def test_cross_batch_conclusion_keeps_original_event_context(self):
        event = event_record('scope-a', 'policy-a', 7, 100, 'event-a')
        event.context.batch_id = 'original-batch'
        event.context.record_sequence = 42
        self.assertEqual([], events([self.state.process(event, 0, self.policies)]))
        conclusion = signal_record('scope-a', 'policy-a', 7, 120, 'reverse_shell_pattern',
                                   signal_pb2.SIGNAL_STAGE_CONCLUSION)
        conclusion.signal.event_refs.extend(['event-a', 'event-a'])
        output = events([self.state.process(conclusion, 0, self.policies)])
        self.assertEqual(1, len(output))
        self.assertEqual(event.event, output[0].event)
        self.assertEqual(event.context, output[0].context)

    def test_candidate_does_not_select_event(self):
        event = event_record('scope-a', 'policy-a', 7, 100, 'event-a')
        candidate = signal_record('scope-a', 'policy-a', 7, 110, 'candidate',
                                  signal_pb2.SIGNAL_STAGE_CANDIDATE)
        candidate.signal.event_refs.append('event-a')
        self.assertEqual([], events(self.state.process_batch([event, candidate], 0, self.policies)))

    def test_finding_without_incident_still_retains_evidence(self):
        records = self.causal_batch()
        self.policy.detection.converge.mode = 'additive_threshold'
        self.policy.detection.converge.additive_risk_threshold = 1000
        output = self.state.process_batch(records, 0, self.policies)
        self.assertFalse(any(a.WhichOneof('payload') == 'incident'
                             for result in output for a in result.artifacts))
        self.assertEqual({'write', 'fork', 'connect'}, {a.event.id for a in events(output)})

    def test_new_evidence_is_retained_even_when_incident_id_was_emitted(self):
        records = self.causal_batch()
        first = self.state.process_batch(records, 0, self.policies)
        repeat = type(records[2])()
        repeat.CopyFrom(records[2])
        repeat.event.id = 'connect-new'
        repeat.event.occurred_at_ns = 170
        repeat.context.observed_at_unix_nano = 170
        with patch.object(module, 'analyze', wraps=module.analyze) as analyze:
            ordinary = self.state.process(repeat, 0, self.policies)
            self.assertEqual(0, analyze.call_count)
            self.assertEqual([], events([ordinary]))
        trigger = signal_record('scope-a', 'policy-a', 7, 180, 'another-rule',
                                signal_pb2.SIGNAL_STAGE_CANDIDATE)
        output = self.state.process(trigger, 0, self.policies)
        self.assertIn('connect-new', {a.event.id for a in events([output])})
        self.assertTrue(any(a.WhichOneof('payload') == 'incident'
                            for result in first for a in result.artifacts))

    def test_missing_reference_is_explicit_without_suppressing_conclusion(self):
        conclusion = signal_record('scope-a', 'policy-a', 7, 120, 'reverse_shell_pattern',
                                   signal_pb2.SIGNAL_STAGE_CONCLUSION)
        conclusion.signal.event_refs.append('missing')
        output = self.state.process(conclusion, 0, self.policies)
        self.assertTrue(any(a.WhichOneof('payload') == 'signal' for a in output.artifacts))
        self.assertTrue(getattr(output, 'evidence_gaps', ()), 'missing evidence needs a diagnostic')
        self.assertEqual('evidence_event_unavailable', output.evidence_gaps[0].reason_code)
        self.assertIn('missing', output.evidence_gaps[0].message)

    def test_restored_state_can_resolve_previous_batch_event(self):
        event = event_record('scope-a', 'policy-a', 7, 100, 'event-a')
        self.state.process(event, 0, self.policies)
        restored = module.DetectionState()
        restored.restore('scope-a', self.state.records('scope-a'), self.policies)
        conclusion = signal_record('scope-a', 'policy-a', 7, 120, 'conclusion',
                                   signal_pb2.SIGNAL_STAGE_CONCLUSION)
        conclusion.signal.event_refs.append('event-a')
        self.assertEqual(['event-a'], [a.event.id for a in events([
            restored.process(conclusion, 0, self.policies)])])

    def causal_batch(self):
        self.policy.detection.endpoint_rules.extend(['payload_dropped', 'suspicious_exec_connect'])
        self.policy.detection.converge.cross_lineage = True
        records = causal_records()
        records[0].context.observed_at_unix_nano = 150
        records[1].context.observed_at_unix_nano = 160
        return [*records[2:], *records[:2]]


class EvidenceRetentionPerformanceContractTest(unittest.TestCase):
    def test_retention_does_not_change_detector_calls_graph_rebuilds_or_findings(self):
        from streaming.detection.evidence_retention import retain_evidence_events
        records = causal_records()
        records[0].context.observed_at_unix_nano = 150
        records[1].context.observed_at_unix_nano = 160
        records = [*records[2:], *records[:2]]
        policy = detection_policy('tenant-a', 'policy-a', 7, state_retention_ns=10000)
        policy.detection.endpoint_rules.extend(['payload_dropped', 'suspicious_exec_connect'])
        policy.detection.converge.cross_lineage = True
        results = []
        for select in (lambda *args: ((), ()), retain_evidence_events):
            state = module.DetectionState()
            with patch.object(module, 'retain_evidence_events', select), patch.object(
                module, 'analyze', wraps=module.analyze
            ) as analyze:
                output = state.process_batch(records, 0, {policy_key(policy): policy})
            results.append((analyze.call_count,
                            sum(r.metrics.get('graph_rebuild_calls', 0) for r in output),
                            [a.SerializeToString(deterministic=True) for r in output
                             for a in r.artifacts if a.WhichOneof('payload') != 'event']))
        self.assertEqual(results[0], results[1])

    def test_many_missing_references_do_not_duplicate_the_signal_payload(self):
        state = module.DetectionState()
        policy = detection_policy('tenant-a', 'policy-a', 7)
        conclusion = signal_record('scope-a', 'policy-a', 7, 100, 'conclusion',
                                   signal_pb2.SIGNAL_STAGE_CONCLUSION)
        conclusion.signal.event_refs.extend(f'missing-{i}' for i in range(501))
        output = state.process(conclusion, 0, {policy_key(policy): policy})
        self.assertLessEqual(len(output.evidence_gaps), 6)
        self.assertTrue(all(gap.telemetry.WhichOneof('payload') is None
                            for gap in output.evidence_gaps))
        self.assertEqual(501, output.metrics['missing_evidence_events'])
