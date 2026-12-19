"""WAFBench Modular CLI Package."""

import os
import sys

_CLI_PKG_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_CLI_PKG_DIR)
_RUNNER_DIR = os.path.join(_REPO_ROOT, "runner")

if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)
if _RUNNER_DIR not in sys.path:
    sys.path.insert(0, _RUNNER_DIR)
