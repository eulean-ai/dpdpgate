"""Detection engine. Importing this package registers all built-in detectors."""

from . import common, india  # noqa: F401  (registration side effects)
from .base import Detector, Span, all_detectors, get_detector, resolve_overlaps

__all__ = ["Detector", "Span", "all_detectors", "get_detector", "resolve_overlaps"]
