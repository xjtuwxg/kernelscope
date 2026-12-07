"""OS profiles. Each maps kscope's OS-neutral views onto one kernel."""

from __future__ import annotations

from .xv6_x86_64 import Xv6X86_64

PROFILES = {
    Xv6X86_64.name: Xv6X86_64,
}


def detect_profile(src: str):
    for cls in PROFILES.values():
        try:
            if cls.detect(src):
                return cls
        except OSError:
            continue
    return None
