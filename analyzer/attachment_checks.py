"""Attachment checks: risky file types. Files are never opened."""

from __future__ import annotations

from pathlib import PurePosixPath

RISKY_EXTENSIONS: dict[str, str] = {
    ".html": "HTML attachment (credential phishing page)",
    ".htm": "HTML attachment (credential phishing page)",
    ".iso": "Disk image (often bypasses email filters)",
    ".img": "Disk image (often bypasses email filters)",
    ".zip": "Archive (can hide executables)",
    ".rar": "Archive (can hide executables)",
    ".7z": "Archive (can hide executables)",
    ".docm": "Macro-enabled Word document",
    ".xlsm": "Macro-enabled Excel document",
    ".pptm": "Macro-enabled PowerPoint document",
    ".exe": "Executable",
    ".scr": "Screen saver executable",
    ".js": "Script",
    ".vbs": "Script",
    ".bat": "Batch script",
    ".cmd": "Command script",
    ".lnk": "Windows shortcut",
    ".ps1": "PowerShell script",
    ".hta": "HTML application",
    ".svg": "SVG file (can carry active content)",
    ".one": "OneNote file (can hide scripts)",
}


def attachment_extension(filename: str | None) -> str:
    return PurePosixPath((filename or "").lower()).suffix


def check_attachments(parsed) -> list[dict]:
    findings: list[dict] = []
    for att in parsed.attachments:
        suffix = attachment_extension(att.get("filename"))
        if suffix in RISKY_EXTENSIONS:
            findings.append(
                {
                    "area": "Attachment",
                    "title": "Risky attachment type",
                    "detail": f'{att.get("filename")} ({suffix}) — {RISKY_EXTENSIONS[suffix]}',
                    "points": 15,
                }
            )
    return findings
