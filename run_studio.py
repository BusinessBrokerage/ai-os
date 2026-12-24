#!/usr/bin/env python
"""Start AI-OS Studio server"""
import sys
import os
from pathlib import Path

project_root = Path(os.path.abspath(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(project_root, "tools"))

from ai_forge.webapp import serve_forever

if __name__ == "__main__":
    serve_forever(project_root, port=8795, open_browser=True)
