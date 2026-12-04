"""Detector configuration (EXPERIMENTAL). One place for lists, windows and limits.
Every list is a starting set for lab tuning, not a vetted allowlist. Paths are matched lower-case.
Field names used by the detector are placeholders for your EDR/ETW/Sysmon schema.
"""
from __future__ import annotations

DEFAULT_CONFIG = {
    # directories where an unsigned binary is a hunting lead
    "suspicious_paths": ("\\users\\", "\\appdata\\", "\\temp\\", "\\downloads\\", "\\desktop\\"),
    # processes that legitimately create executable private memory (JIT). Reviewed list; PowerShell is NOT exempt.
    "jit_allowlist": ("\\chrome.exe", "\\msedge.exe", "\\firefox.exe", "\\java.exe", "\\node.exe", "\\dotnet.exe"),
    "audio_allowlist": ("\\teams.exe", "\\zoom.exe", "\\chrome.exe", "\\msedge.exe", "\\firefox.exe",
                        "\\discord.exe", "\\audiodg.exe", "\\soundrecorder.exe"),
    "thread_exemptions": ("\\csrss.exe", "\\msmpeng.exe"),
    # callback-taking APIs seen in the READ loader posts (EnumDesktopsA) plus common siblings: a starting set
    "callback_apis": ("EnumDesktopsA", "EnumDesktopsW", "EnumWindows", "EnumChildWindows",
                      "EnumSystemLocalesA", "EnumTimeFormatsA"),
    "access_binaries": ("sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe"),
    "load_library_names": ("loadlibrarya", "loadlibraryw"),
    # correlation windows (seconds)
    "loader_window": 60,
    "injection_window": 60,
    "audio_window": 300,
    # memory bounds: processes idle longer than state_ttl are forgotten; at most max_processes tracked
    "state_ttl": 900,
    "max_processes": 10000,
}
