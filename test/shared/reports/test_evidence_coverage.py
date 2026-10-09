import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import evidence_coverage


class EvidenceCoverageTest(unittest.TestCase):
    def test_candidate_reference_is_not_required(self):
        result = evidence_coverage.check([], [{'id': 'candidate', 'stage': 'SIGNAL_STAGE_CANDIDATE', 'event_refs': ['a']}], [])
        self.assertEqual([], result['missing_event_refs'])

    def test_conclusion_and_graph_reference_union_requires_real_documents(self):
        signals = [{'id': 'conclusion', 'stage': 'SIGNAL_STAGE_CONCLUSION', 'event_refs': ['a']}]
        incidents = [{'evidence': {'edges': [{'event_refs': ['a', 'b']}]}}]
        result = evidence_coverage.check([{'id': 'a'}], signals, incidents)
        self.assertEqual(['b'], result['missing_event_refs'])
        self.assertEqual(2, result['required_events'])
        self.assertEqual([], evidence_coverage.check([{'id': 'a'}, {'id': 'b'}], signals, incidents)['missing_event_refs'])

    def test_candidate_before_expected_conclusion_is_not_ready(self):
        expected = {'labels': {'signals': [{'id': 'verdict', 'name': 'attack'}]},
                    'objectives': {'alert': {'required_signals': ['verdict']}}}
        pending = evidence_coverage.check([], [{'name': 'candidate', 'stage': 'SIGNAL_STAGE_CANDIDATE'}], [], expected)
        self.assertEqual(['attack'], pending['missing_expected_signals'])
        complete = evidence_coverage.check([{'id': 'a'}], [
            {'name': 'attack', 'stage': 'SIGNAL_STAGE_CONCLUSION', 'event_refs': ['a']}], [], expected)
        self.assertFalse(complete['missing_expected_signals'])
        self.assertFalse(complete['missing_event_refs'])

    def test_expected_conclusion_stage_cannot_be_satisfied_by_candidate(self):
        expected = {'labels': {'signals': [{'id': 'v', 'name': 'attack', 'stage': 'conclusion'}]},
                    'objectives': {'alert': {'required_signals': ['v']}}}
        result = evidence_coverage.check([], [{'name': 'attack', 'stage': 'SIGNAL_STAGE_CANDIDATE'}], [], expected)
        self.assertEqual(['attack'], result['missing_expected_signals'])

    def test_malicious_expected_facts_do_not_pass_with_empty_reference_set(self):
        expected = {'kind': 'malicious', 'objectives': {'evidence': {'required_events': ['a']}}}
        result = evidence_coverage.check([], [], [], expected)
        self.assertTrue(result['awaiting_evidence'])
