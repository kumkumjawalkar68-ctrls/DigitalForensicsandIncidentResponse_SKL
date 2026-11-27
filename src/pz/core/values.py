"""Small normalizers shared by parsers. They do not open files."""

from __future__ import annotations


def base_name(path: str) -> str:
    """Last path segment for either Windows or POSIX text."""

    normalized = path.replace("\\", "/").rstrip("/")
    if not normalized:
        return ""
    return normalized.split("/")[-1]


def normalize_pid(value: object) -> str:
    """Store decimal and 0x-hex process ids as decimal strings.

    Correlation is exact string equality after this step. It does not try to
    resolve PID reuse across reboots.
    """

    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        if text.lower().startswith("0x"):
            return str(int(text, 16))
        if text.isdigit():
            return str(int(text, 10))
    except ValueError:
        return text
    return text


def clip(value: object, limit: int = 2000) -> str:
    text = "" if value is None else str(value).replace("\x00", "")
    if len(text) <= limit:
        return text
    return text[:limit] + "...[truncated]"
