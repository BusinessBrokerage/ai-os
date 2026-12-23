#!/usr/bin/env python3
"""Entrypoint wrapper for ai-forge local-first orchestration engine."""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from ai_forge.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
