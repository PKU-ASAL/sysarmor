"""Built-in Detector catalog.

Single source of truth for which Detectors ship with the streaming application.
It exists so registration is one reviewable list rather than a literal buried in
package init, and so tests can assert it against the Manager's own allow-list.

Beware: adding a Detector here widens the production default set. A policy that
omits ``detectors`` falls back to every registered name, so a catalog entry is
not additive-only -- it starts running on policies that never named it.
"""

from .nodlink.detector import NodlinkDetector
from .registry import DetectorRegistry
from .rule_correlation import RuleCorrelationDetector
from .velox.detector import VeloxDetector

BUILTIN_DETECTORS: dict[str, type] = {
    RuleCorrelationDetector.name: RuleCorrelationDetector,
    NodlinkDetector.name: NodlinkDetector,
    VeloxDetector.name: VeloxDetector,
}


def install_builtins() -> None:
    """Register the built-in Detectors with the SDK registry."""
    DetectorRegistry.register(BUILTIN_DETECTORS)
