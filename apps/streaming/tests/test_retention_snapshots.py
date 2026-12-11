import unittest

from streaming.detection.state import DetectionState
from tests.test_detection_state import detection_policy, event_record, policy_key


class RetentionSnapshotTest(unittest.TestCase):
    def test_capacity_eviction_keeps_snapshot_equal_to_retained_records(self):
        state = DetectionState(max_scope_records=2)
        policy = detection_policy("tenant-a", "policy-a", 7)
        for index in range(10):
            state.process(event_record("scope-a", "policy-a", 7, 100 + index,
                                       f"event-{index}"), 0, {policy_key(policy): policy})
        self.assertEqual({"event-8", "event-9"}, state.event_ids("scope-a"))
        self.assertEqual(state.event_ids("scope-a"),
                         {event.id for event in state._scopes["scope-a"].event_snapshot})

    def test_ttl_eviction_does_not_leave_expired_facts_in_snapshot(self):
        state = DetectionState()
        policy = detection_policy("tenant-a", "policy-a", 7, state_retention_ns=10)
        for observed, identity in ((100, "old"), (120, "current")):
            state.process(event_record("scope-a", "policy-a", 7, observed, identity),
                          0, {policy_key(policy): policy})
        restored = DetectionState()
        restored.restore("scope-a", state.records("scope-a"), {policy_key(policy): policy})
        self.assertEqual(restored._scopes["scope-a"].event_snapshot,
                         state._scopes["scope-a"].event_snapshot)
