"""Technique-family registry. Every family carries an explicit EVIDENCE level so nothing
unread is presented as validated.

EVIDENCE levels:
  READ        - post/page text was read in this project
  ABSTRACT    - only a talk abstract or search snippet was seen
  LISTED      - named by the user, not found or not read
Rule STATUS:
  BUILT       - rule/logic exists and has synthetic-event tests
  DRAFT       - rule written from READ evidence; no tests on real telemetry
  SPEC        - design only
All rules are EXPERIMENTAL; none is validated on real telemetry.
"""
FAMILIES = {
  "inmem_loader": {
    "title": "In-memory transform/recover/execute loaders (ciphers, DFT, NTT)",
    "evidence": "READ", "posts": ["#1 RC5", "#44 DFT", "#47 Trivium"],
    "unread": ["#20,26,30,32,34,35,38,43 (search snippets only)", "#48 NTT (post not found)"],
    "rules": {"B": "BUILT", "B2": "BUILT", "C": "BUILT", "G": "BUILT", "D(correlation)": "BUILT",
              "YARA E/F": "BUILT (hunting)"},
    "primary_defense": ["application control", "memory-behavior telemetry", "correlation"],
  },
  "persistence_ifeo": {
    "title": "IFEO persistence: SilentProcessExit MonitorProcess and IFEO Debugger",
    "evidence": "READ", "posts": ["pers-10 IFEO", "pers-12 Accessibility Features (sethc)"],
    "unread": ["pers-1 run keys, pers-9, pers-22, pers-23, pers-25 symlink, pers-26, pers-29 (snippets only)"],
    "rules": {"P1 IFEO Debugger": "DRAFT", "P2 SilentProcessExit": "DRAFT", "P3 accessibility binary": "DRAFT"},
    "primary_defense": ["registry telemetry", "application control", "restrict IFEO writes"],
  },
  "injection": {
    "title": "Process injection (classic DLL injection, SetWindowsHookEx)",
    "evidence": "ABSTRACT", "posts": ["injection-2 (repo snippet)", "injection-7 (title/snippet)"],
    "unread": ["all injection posts"],
    "rules": {"I1 cross-process write + remote thread": "SPEC"},
    "primary_defense": ["EDR cross-process telemetry", "application control"],
  },
  "acoustic": {
    "title": "Acoustic covert channel (FSK / Goertzel, ultrasonic, DFT-keyed payload)",
    "evidence": "ABSTRACT", "posts": ["hack.lu 2026 abstract", "malware-tricks-56 / 62 / 65 (snippets)",
                                      "signal-malware-delivery-poc repo (snippet)"],
    "unread": ["full talk source (abstract says released after the session)"],
    "rules": {"AU1 audio stream by non-media process": "DRAFT", "AU2 audio + decode chain correlation": "BUILT"},
    "primary_defense": ["audio-device access control", "correlation with loader chain", "application control"],
  },
  "math_obfuscation": {
    "title": "Math-based obfuscation (DFT with phase key, NTT, Walsh, S-box generation)",
    "evidence": "READ (#44) / ABSTRACT (others)", "posts": ["#44 DFT"],
    "unread": ["#33 S-box, #37 Walsh, #48 NTT"],
    "rules": {"no algorithm signature": "BY DESIGN", "entropy hunting": "SPEC"},
    "primary_defense": ["same chain as inmem_loader"],
    "note": "Talk abstract claims DFT-keyed payload defeats entropy/signature scanning. Treat entropy rules as hunting only.",
  },
  "ai_research": {
    "title": "AI research (neural distinguisher #46, physics-guided demodulator, perplexity, AI deobfuscation)",
    "evidence": "ABSTRACT", "posts": ["#46 (snippet)", "malware-tricks-65 (snippet)"],
    "unread": ["all"],
    "rules": {"none": "N/A"},
    "primary_defense": ["inventory only; no runtime rule justified by current evidence"],
  },
}
