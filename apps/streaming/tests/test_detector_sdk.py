"""The Detector SDK boundary: standalone import, identity, and catalog wiring."""

import importlib
import os
import subprocess
import sys
import unittest


def load_sdk():
    try:
        return importlib.import_module("detector_sdk")
    except ModuleNotFoundError as error:
        raise AssertionError("detector_sdk is not implemented") from error


class SdkBoundaryTest(unittest.TestCase):
    def test_sdk_imports_standalone_without_registering(self):
        """A bare SDK import pulls in no app code and self-registers nothing.

        Run out of process: any earlier test that imported the detectors package
        would otherwise have already populated the shared class-level registry.
        """
        program = (
            "import detector_sdk, sys;"
            "print(sorted(detector_sdk.DetectorRegistry.known()));"
            "print([m for m in sys.modules if m.startswith('streaming')])"
        )
        result = subprocess.run(
            [sys.executable, "-c", program],
            capture_output=True,
            text=True,
            env=os.environ,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        registered, leaked = result.stdout.strip().splitlines()
        self.assertEqual("[]", registered, "SDK must not self-register")
        self.assertEqual("[]", leaked, "SDK must not import streaming")

    def test_reexported_objects_are_identical(self):
        """The alias modules must share objects, not hold copies.

        A duplicated definition would compare unequal in dataclass/regex paths
        and drift silently, so identity is asserted rather than equality.
        """
        sdk = load_sdk()
        contracts = importlib.import_module("streaming.detectors.contracts")
        registry = importlib.import_module("streaming.detectors.registry")

        for name in (
            "AnalysisContext",
            "Detector",
            "DetectorBatch",
            "DetectorDelta",
            "DetectionFinding",
            "DetectorInputs",
            "DetectionResult",
            "RequiredInput",
            "StateRequirements",
            "cross_lineage_enabled",
            "detector_state_key",
        ):
            with self.subTest(name=name):
                self.assertIs(getattr(contracts, name), getattr(sdk, name))

        self.assertIs(registry.DetectorRegistry, sdk.DetectorRegistry)


class BuiltinCatalogTest(unittest.TestCase):
    def test_catalog_is_installed_on_package_import(self):
        """Importing the detectors package is what installs the default set."""
        importlib.import_module("streaming.detectors")
        catalog = importlib.import_module("streaming.detectors.catalog")
        sdk = load_sdk()
        self.assertEqual(
            set(catalog.BUILTIN_DETECTORS), set(sdk.DetectorRegistry.known())
        )

    def test_builtin_names_are_stable(self):
        """Detector names are wire-visible: policies address them by name.

        A policy that omits ``detectors`` falls back to every registered name,
        so a rename here silently changes both the allow-list and the default
        running set.
        """
        importlib.import_module("streaming.detectors")
        sdk = load_sdk()
        self.assertEqual(
            {"rule-correlation-v1", "nodlink", "velox"}, set(sdk.DetectorRegistry.known())
        )

    def test_empty_names_build_every_registered_detector(self):
        """Omitting names runs the whole registry; unknown names fail loudly."""
        importlib.import_module("streaming.detectors")
        registry = load_sdk().DetectorRegistry
        self.assertEqual(
            registry.known(), {detector.name for detector in registry.build()}
        )
        with self.assertRaises(ValueError):
            registry.build(["no-such-detector"])


if __name__ == "__main__":
    unittest.main()
