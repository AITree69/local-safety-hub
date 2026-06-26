"""Heuristic checkers for the Safety Hub.

Each module exposes an `analyze(...)` function that takes a string (and
optionally some context) and returns a plain dict — suitable for direct
JSON response. All checkers are pure-Python, offline, and deterministic
so they're easy to test and safe to call from a public web form.
"""
