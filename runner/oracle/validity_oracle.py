#!/usr/bin/env python3
"""
Validity & Inconclusive Classification Rules (Table 5.1) and metric cell assignment.
Delegates directly to telemetry.correlation so runner and telemetry share one
canonical classification implementation.
"""

import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from telemetry.correlation import WAF_STATES, assign_metric_cell, classify_validity

__all__ = ["WAF_STATES", "classify_validity", "assign_metric_cell"]
