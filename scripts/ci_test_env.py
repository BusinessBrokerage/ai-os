"""Process environment isolation for tests that share a Windows interpreter."""
import contextlib
import os
from unittest.mock import patch


@contextlib.contextmanager
def patched_environment(values, *, clear=False):
    """Keep empty inherited entries visible to native children after teardown."""
    empty = [k for k, v in os.environ.items() if not v] if os.name == "nt" else []
    try:
        with patch.dict(os.environ, values, clear=clear) as env:
            yield env
    finally:
        if empty:
            # patch.dict restores the entire mapping. On Windows the CRT
            # removes NAME= while Python's mapping still reports an empty value.
            import ctypes
            from ctypes import wintypes

            restore = ctypes.WinDLL("kernel32", use_last_error=True).SetEnvironmentVariableW
            restore.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR)
            restore.restype = wintypes.BOOL
            for key in empty:
                if not restore(key, ""):
                    raise ctypes.WinError(ctypes.get_last_error())
