#!/usr/bin/env python3
"""Backwards-compatible entrypoint shim for WAFBench CLI."""

import os
import sys

_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from cli.main import main

if __name__ == "__main__":
    main()
