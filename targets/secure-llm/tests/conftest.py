"""Make the vendored recipes importable and skip tests whose dependency is missing."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "code"))
