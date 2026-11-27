"""Reserved: USB Auditor — device activity and potential exfiltration review.

Not implemented in this development task. The module keeps a stable name and
refusal path so it can be integrated later without redesigning the CLI or case
store. This version does not query live USB devices or copy files from them.
"""

from __future__ import annotations

from pz.modules.base import assert_reserved
from pz.modules.registry import get_module


def describe() -> str:
    return get_module("usb_auditor").summary


def refuse() -> None:
    assert_reserved(get_module("usb_auditor"))
