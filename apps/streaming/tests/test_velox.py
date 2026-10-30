import unittest

from packages.contracts.proto.policy.v1 import policy_pb2
from packages.contracts.proto.signal.v1 import signal_pb2

from tests.test_analysis import endpoint_signal, process

from streaming.detectors.contracts import DetectorDelta, DetectorInputs
from streaming.detectors.velox.detector import (
    MIN_SCORINGS,
    VeloxDetector,
    nearest_rank,
)
from streaming.detectors.velox.state import Scoring, VeloxState


class VeloxDetectorTest(unittest.TestCase):
    def test_state_round_trip_is_deterministic(self):
        state = VeloxState(
            scorings=(Scoring("signal-b", 2.0), Scoring("signal-a", 1.5))
        )

        encoded = state.encode()

        self.assertEqual(encoded, VeloxState.decode(encoded).encode())

    def test_nearest_rank_quantile_is_correct(self):
        values = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]

        self.assertEqual(10, nearest_rank(values, 0.95))
        self.assertEqual(5, nearest_rank(values, 0.5))

    def test_ignores_non_model_candidates(self):
        rule = endpoint_signal(
            "some_rule", "lin-a", process("p-a"),
            detector_kind=signal_pb2.DETECTOR_KIND_RULE,
        )

        result = VeloxDetector().analyze(DetectorInputs(signals=(rule,)))

        self.assertEqual((), result.derived_signals)
        self.assertEqual((), result.findings)
        self.assertEqual(0, result.diagnostics["score_count"])

    def test_rejects_incomplete_model_identity(self):
        signal = endpoint_signal(
            "model_anomaly", "lin-a", process("p-a"),
            detector_kind=signal_pb2.DETECTOR_KIND_MODEL,
        )
        signal.event_refs.append("event-a")

        result = VeloxDetector().analyze(DetectorInputs(
            signals=(signal,), delta=DetectorDelta(new_signals=(signal,))
        ))

        self.assertEqual((), result.derived_signals)
        self.assertEqual(
            "incomplete_model_identity",
            result.diagnostics["rejected_signals"][0]["reason"],
        )

    def test_warmup_blocks_conclusion(self):
        candidate = model_signal("p-a", "event-a", rarity=100.0)

        result = VeloxDetector().analyze(DetectorInputs(
            signals=(candidate,), delta=DetectorDelta(new_signals=(candidate,))
        ))

        self.assertEqual((), result.derived_signals)
        self.assertFalse(result.diagnostics["warmup_ready"])

    def test_promotes_outlier_above_quantile(self):
        state = warmed_state()
        candidate = model_signal("p-a", "event-a", rarity=10.0)

        result = VeloxDetector().analyze(DetectorInputs(
            signals=(candidate,), detector_state=state,
            delta=DetectorDelta(new_signals=(candidate,)),
        ))

        self.assertEqual(("velox_anomaly",), tuple(s.name for s in result.derived_signals))
        self.assertEqual(1, len(result.findings))

    def test_does_not_promote_score_below_quantile(self):
        state = warmed_state()
        candidate = model_signal("p-a", "event-a", rarity=1.0)

        result = VeloxDetector().analyze(DetectorInputs(
            signals=(candidate,), detector_state=state,
            delta=DetectorDelta(new_signals=(candidate,)),
        ))

        self.assertEqual((), result.derived_signals)

    def test_expired_signal_is_removed_from_state(self):
        state = warmed_state()

        result = VeloxDetector().analyze(DetectorInputs(
            detector_state=state,
            delta=DetectorDelta(expired_signal_refs=("s000",)),
        ))

        self.assertEqual(MIN_SCORINGS - 1, result.diagnostics["score_count"])
        self.assertNotIn("s000", {s.signal_id for s in VeloxState.decode(result.state_update).scorings})

    def test_conclusion_carries_graph_identity_and_references(self):
        state = warmed_state()
        candidate = model_signal("p-a", "event-a", rarity=10.0)

        result = VeloxDetector().analyze(DetectorInputs(
            signals=(candidate,), detector_state=state,
            delta=DetectorDelta(new_signals=(candidate,)),
        ))

        conclusion = result.derived_signals[0]
        self.assertEqual(signal_pb2.DETECTOR_KIND_GRAPH, conclusion.detector_kind)
        self.assertEqual(signal_pb2.SIGNAL_STAGE_CONCLUSION, conclusion.stage)
        self.assertEqual(signal_pb2.SIGNAL_WHERE_CLOUD, conclusion.where)
        self.assertEqual(["signal-p-a"], list(conclusion.signal_refs))
        self.assertEqual(["event-a"], list(conclusion.event_refs))
        self.assertEqual("velox", conclusion.labels["detector"])
        finding = result.findings[0]
        self.assertEqual("velox:signal-p-a", finding.correlation_key)
        self.assertEqual(10.0, finding.node_scores["process:p-a"])
        self.assertEqual(conclusion.id, finding.conclusion.id)
        self.assertEqual(("signal-p-a",), tuple(s.id for s in finding.contributors))

    def test_incremental_ignores_snapshot_candidates(self):
        state = warmed_state()
        old_candidate = model_signal("p-old", "event-old", rarity=10.0)
        new_candidate = model_signal("p-a", "event-a", rarity=10.0)

        result = VeloxDetector().analyze(DetectorInputs(
            signals=(old_candidate, new_candidate),
            detector_state=state,
            delta=DetectorDelta(new_signals=(new_candidate,)),
        ))

        self.assertEqual(1, len(result.findings))
        self.assertEqual(["signal-p-a"], list(result.derived_signals[0].signal_refs))
        self.assertEqual(MIN_SCORINGS + 1, result.diagnostics["score_count"])

    def test_released_through_generic_investigation(self):
        from streaming.detection.analysis import analyze

        state = {"velox@1/state-1": warmed_state()}
        candidate = model_signal("p-a", "event-a", rarity=10.0)

        result = analyze(
            [], [candidate], policy_pb2.DetectionPolicy(detectors=["velox"]),
            detector_states=state,
        )

        self.assertEqual(("velox_anomaly",), tuple(s.name for s in result.cloud_signals))
        self.assertEqual(1, len(result.incidents))


def warmed_state():
    scorings = tuple(Scoring(f"s{index:03d}", 1.0) for index in range(MIN_SCORINGS))
    return VeloxState(scorings).encode()


def model_signal(process_id, event_id, rarity=1.0):
    signal = endpoint_signal(
        "model_anomaly", "lin-a", process(process_id),
        detector_kind=signal_pb2.DETECTOR_KIND_MODEL,
        signal_id="signal-" + process_id,
    )
    signal.model_ref = "model:process-profile-velox"
    signal.model_version = "1"
    signal.model_digest = "sha256:test"
    signal.feature_schema = "FeatureSchemaV4"
    signal.event_refs.append(event_id)
    signal.local_rarity = rarity
    return signal


if __name__ == "__main__":
    unittest.main()