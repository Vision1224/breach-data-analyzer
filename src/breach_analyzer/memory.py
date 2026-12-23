"""Process memory measurement helpers.

The toolkit claims bounded memory, so the claim must be observable. These
helpers report the resident set size (RSS) high-water mark of the current
process on platforms where the kernel exposes it, and ``None`` elsewhere.
"""

from __future__ import annotations

import os
import sys
from typing import Optional

_KB_SCALE = 1024
_MACOS_SCALE = 1


def peak_rss_bytes() -> Optional[int]:
    """Peak resident set size of this process in bytes, or ``None``."""
    try:
        import resource
    except ImportError:  # pragma: no cover - non-POSIX platforms
        return None
    try:
        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    except (OSError, ValueError):  # pragma: no cover - defensive
        return None
    if sys.platform == "darwin":
        return int(usage) * _MACOS_SCALE
    return int(usage) * _KB_SCALE


def current_rss_bytes() -> Optional[int]:
    """Current resident set size in bytes, or ``None`` when unavailable."""
    statm = "/proc/self/statm"
    if os.path.exists(statm):
        try:
            with open(statm, "r", encoding="ascii") as handle:
                fields = handle.read().split()
            return int(fields[1]) * os.sysconf("SC_PAGE_SIZE")
        except (OSError, ValueError, IndexError):  # pragma: no cover - defensive
            return None
    if sys.platform == "darwin":  # pragma: no cover - macOS only
        try:
            import resource

            return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        except (ImportError, OSError, ValueError):
            return None
    return None


def format_bytes(value: Optional[int]) -> str:
    """Render a byte count for human-readable reports."""
    if value is None:
        return "unavailable"
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if size < 1024.0 or unit == "PiB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} PiB"  # pragma: no cover - unreachable


__all__ = ["current_rss_bytes", "format_bytes", "peak_rss_bytes"]
