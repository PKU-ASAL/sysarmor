"""Stable import path for ``DetectorRegistry``.

The registry lives in ``detector_sdk.registry``. This module re-exports it so
existing ``streaming.detectors.registry`` imports keep resolving to the very
same class object -- an import-path alias, not a compatibility layer. Sharing
the class matters: callers patch ``DetectorRegistry.build`` and subclass it for
test isolation, and both must keep working against one class.
"""

from detector_sdk.registry import DetectorRegistry

__all__ = ["DetectorRegistry"]
