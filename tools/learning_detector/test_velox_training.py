import json
import math
import tempfile
import unittest
from pathlib import Path

from inference import score_profile_velox
from model_bundle import SCHEMA_VELOX, validate_bundle
from prepare_velox import prepare
from profile_dataset import read_profiles
from training import TrainingConfig
from velox_training import BEHAVIOR_VOCAB, train_velox_bundle


def write_profiles(path: Path, prefix: str) -> Path:
    specs = [
        ("bash", ["process.exec", "file.read", "file.write"]),
        ("curl", ["process.exec", "network.connect"]),
        ("cat", ["process.exec", "file.read"]),
        ("echo", ["process.exec", "file.write"]),
    ]
    events = []
    seq = 0
    for binary, behaviors in specs:
        for behavior in behaviors:
            events.append({
                "id": f"{prefix}-{seq}", "behavior": behavior,
                "subjectProc": {"stableId": f"{prefix}-{binary}", "binary": f"/bin/{binary}", "argv": [binary]},
                "object": {},
            })
            seq += 1
    path.write_text("".join(json.dumps(event) + "\n" for event in events))
    return path


def tiny_config(target_rate: float = 0.25) -> TrainingConfig:
    return TrainingConfig(dimension=4, hidden_dimension=3, latent_dimension=2,
                          bucket_count=16, epochs=20, seed=7, target_rate=target_rate)


class VeloxTrainingTest(unittest.TestCase):
    def test_train_velox_bundle_produces_valid_v4_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            training = write_profiles(root / "training.ndjson", "train")
            calibration = write_profiles(root / "calibration.ndjson", "cal")
            bundle = train_velox_bundle(
                read_profiles(training), read_profiles(calibration), tiny_config()
            )
            self.assertEqual(SCHEMA_VELOX, bundle["feature_schema"])
            self.assertEqual(list(BEHAVIOR_VOCAB), bundle["behavior_vocab"])
            self.assertIn("classifier", bundle)
            self.assertNotIn("vae", bundle)
            validate_bundle(bundle)

    def test_score_profile_velox_is_finite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            training = write_profiles(root / "training.ndjson", "train")
            calibration = write_profiles(root / "calibration.ndjson", "cal")
            bundle = train_velox_bundle(
                read_profiles(training), read_profiles(calibration), tiny_config()
            )
            for profile in read_profiles(calibration):
                score = score_profile_velox(profile, bundle)
                self.assertTrue(math.isfinite(score))

    def test_prepare_velox_is_reproducible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            training = write_profiles(root / "training.ndjson", "train")
            calibration = write_profiles(root / "calibration.ndjson", "cal")
            config = tiny_config()
            first = prepare(training, calibration, root / "first.json", 0.25, config=config)
            second = prepare(training, calibration, root / "second.json", 0.25, config=config)
            self.assertEqual(first, second)
            self.assertEqual((root / "first.json").read_bytes(), (root / "second.json").read_bytes())


if __name__ == "__main__":
    unittest.main()