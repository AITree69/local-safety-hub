"""conftest.py — pytest root configuration."""
import sys
from pathlib import Path

# Ensure the project root is importable when tests are collected.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
