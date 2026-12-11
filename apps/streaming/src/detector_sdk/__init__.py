"""SysArmor Detector SDK: the contract external Detectors are written against.

This package is the stable surface for authoring a cloud-side Detector. It
holds the ``Detector`` Protocol, the structured inputs/results Detectors
exchange, the state-key derivation, and ``DetectorRegistry``.

Boundary: this package must not import ``streaming.*``. It depends only on the
generated protobuf contracts, so it stays reusable outside the Detection Job
and keeps its import graph free of Flink, Kafka, and OpenSearch.

Because the SDK never self-registers, a bare ``import detector_sdk`` yields an
empty registry. Whoever assembles a job decides what gets installed -- the
streaming application does that in ``streaming.detectors.catalog``.
"""

from .contracts import (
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
from .registry import DetectorRegistry

__all__ = [
    "AnalysisContext",
    "cross_lineage_enabled",
    "Detector",
    "DetectorBatch",
    "DetectorDelta",
    "DetectionFinding",
    "DetectorInputs",
    "DetectionResult",
    "DetectorRegistry",
    "detector_state_key",
    "RequiredInput",
    "StateRequirements",
]
