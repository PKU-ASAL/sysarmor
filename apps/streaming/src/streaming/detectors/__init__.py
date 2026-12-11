"""Pluggable cloud-side Detector contract, registry, and built-in detectors."""

from .catalog import install_builtins
from .contracts import (
    AnalysisContext,
    cross_lineage_enabled,
    Detector,
    DetectorInputs,
    DetectionFinding,
    DetectionResult,
    RequiredInput,
    StateRequirements,
)
from .nodlink.detector import NodlinkDetector
from .registry import DetectorRegistry
from .rule_correlation import RuleCorrelationDetector
from .velox.detector import VeloxDetector


# Import side effect, kept deliberately: importing this package is what makes
# the built-in Detectors available to the production default set. The Detection
# Job imports only ``streaming.detectors.registry``, so dropping this call would
# leave the registry empty and a policy without an explicit allow-list would run
# no Detector at all, silently.
install_builtins()

__all__ = [
    "AnalysisContext",
    "Detector",
    "DetectorRegistry",
    "DetectorInputs",
    "DetectionFinding",
    "DetectionResult",
    "RequiredInput",
    "RuleCorrelationDetector",
    "NodlinkDetector",
    "VeloxDetector",
    "StateRequirements",
]
