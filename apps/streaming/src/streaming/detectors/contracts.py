"""Stable import path for the Detector contract.

The contract itself lives in ``detector_sdk.contracts``. This module re-exports
it so existing ``streaming.detectors.contracts`` imports keep resolving to the
very same objects -- an import-path alias, not a compatibility layer holding a
second definition. Objects are imported by name (never ``*``) so identity is
preserved and ``is`` comparisons across both paths hold.
"""

from detector_sdk.contracts import (
    AnalysisContext,
    cross_lineage_enabled,
    Detector,
    DetectorBatch,
    DetectorDelta,
    DetectionFinding,
    DetectorInputs,
    DetectionResult,
    detector_state_key,
    RequiredInput,
    StateRequirements,
)

__all__ = [
    "AnalysisContext",
    "cross_lineage_enabled",
    "Detector",
    "DetectorBatch",
    "DetectorDelta",
    "DetectionFinding",
    "DetectorInputs",
    "DetectionResult",
    "detector_state_key",
    "RequiredInput",
    "StateRequirements",
]
