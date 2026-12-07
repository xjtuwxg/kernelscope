"""OS profiles. Each maps kscope's OS-neutral views onto one kernel."""

from __future__ import annotations

from .xv6_riscv import Xv6RiscV
from .xv6_x86_64 import Xv6X86_64

PROFILES = {
    Xv6X86_64.name: Xv6X86_64,
    Xv6RiscV.name: Xv6RiscV,
}


def detect_profile(src: str):
    for cls in PROFILES.values():
        try:
            if cls.detect(src):
                return cls
        except OSError:
            continue
    return None
