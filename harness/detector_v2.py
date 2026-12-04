"""Detector v2 (EXPERIMENTAL). Per-process, windowed, in-memory only; writes nothing to disk.
Families implemented: loader chain (B/B2 + C/G), persistence (P1-P4), acoustic correlation (AU1, AU2).
Injection is SPEC only (not implemented). All field names are placeholders for your EDR schema.
Output tiers: "alert" (correlated or high-signal) vs "hunt" (single low-confidence lead).
"""
from __future__ import annotations
import time
from collections import defaultdict

CFG = {
    "suspicious_paths": ["\\users\\", "\\appdata\\", "\\temp\\", "\\downloads\\", "\\desktop\\"],
    "jit_allowlist": ["\\chrome.exe", "\\msedge.exe", "\\firefox.exe", "\\java.exe", "\\node.exe", "\\dotnet.exe"],
    "audio_allowlist": ["\\teams.exe", "\\zoom.exe", "\\chrome.exe", "\\msedge.exe", "\\firefox.exe",
                        "\\discord.exe", "\\audiodg.exe", "\\soundrecorder.exe"],
    "thread_exemptions": ["\\csrss.exe", "\\msmpeng.exe"],
    "callback_apis": ["EnumDesktopsA", "EnumDesktopsW", "EnumWindows", "EnumChildWindows",
                      "EnumSystemLocalesA", "EnumTimeFormatsA"],
    "access_binaries": ["sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe"],
    "loader_window": 60,
    "audio_window": 300,
}


class DetectorV2:
    def __init__(self, cfg=None):
        self.cfg = cfg or CFG
        self.state = defaultdict(lambda: {"sig": {}, "fired": set()})
        self.results = []

    def classify(self, e):
        c, t = self.cfg, e.get("type")
        img = (e.get("image_name") or e.get("image_path") or "").lower()
        if t == "process_create":
            if e.get("parent_image", "").lower().endswith("\\werfault.exe") and any(p in img for p in c["suspicious_paths"]):
                return ("werfault_child", f"WerFault spawned user-path process: {img}")
            if any(p in img for p in c["suspicious_paths"]) and not e.get("is_signed", False):
                return ("untrusted_path", f"Unsigned binary in user-writable path: {img}")
        elif t == "memory_protection_change":
            if ("EXECUTE" in e.get("new_protection", "") and e.get("region_type") == "Private"
                    and not any(j in img for j in c["jit_allowlist"])):
                return ("exec_mem", f"Private memory made executable in {img}")
        elif t == "memory_allocation":
            if ("EXECUTE" in e.get("protection", "") and e.get("region_type") == "Private"
                    and not any(j in img for j in c["jit_allowlist"])):
                return ("exec_mem", f"Private allocation created executable in {img}")
        elif t == "thread_create":
            src = e.get("source_image", "").lower()
            if not e.get("start_module") and not any(x in src for x in c["thread_exemptions"]):
                return ("exec_run", f"Thread started in unbacked memory ({src})")
        elif t == "api_call":
            if (e.get("api_name") in c["callback_apis"] and not e.get("callback_module")
                    and e.get("callback_region_type") == "Private"):
                return ("exec_run", f"Callback API {e.get('api_name')} with unbacked pointer in {img}")
        elif t == "audio_stream_open":
            if e.get("direction") == "capture" and not any(a in img for a in c["audio_allowlist"]):
                return ("audio_capture", f"Audio capture opened by {img}")
        elif t == "registry_set":
            tgt = e.get("target_object", "")
            low = tgt.lower()
            ifeo = "\\image file execution options\\" in low
            if ifeo and low.endswith("\\debugger"):
                kind = "access_ifeo" if any(a in low for a in c["access_binaries"]) else "ifeo_debugger"
                return (kind, f"IFEO Debugger set: {tgt}")
            if "\\silentprocessexit\\" in low and (low.endswith("\\monitorprocess") or low.endswith("\\reportingmode")):
                return ("silent_exit", f"SilentProcessExit configured: {tgt}")
            if ifeo and low.endswith("\\globalflag"):
                return ("ifeo_globalflag", f"IFEO GlobalFlag set: {tgt}")
        return None

    def _emit(self, key, tier, rule, reasons):
        st = self.state[key]
        if rule in st["fired"]:
            return
        st["fired"].add(rule)
        self.results.append({"tier": tier, "rule": rule, "process": key, "reasons": list(reasons)})
        print(f"[{tier.upper()}] {rule} on {key}")
        for r in reasons:
            print(f"    - {r}")

    def feed(self, e):
        key = e.get("process_guid") or e.get("pid") or e.get("image_path") or "unknown"
        now = e.get("ts", time.time())
        st = self.state[key]
        st["sig"] = {k: v for k, v in st["sig"].items() if now - v[0] <= self.cfg["audio_window"]}
        hit = self.classify(e)
        if not hit:
            return
        name, reason = hit
        st["sig"][name] = (now, reason)
        sig = st["sig"]

        def recent(n, w):
            return n in sig and now - sig[n][0] <= w

        if name == "access_ifeo":
            self._emit(key, "alert", "P3 accessibility IFEO", [reason])
        elif name == "ifeo_debugger":
            self._emit(key, "alert", "P1 IFEO Debugger", [reason])
        elif name in ("silent_exit", "ifeo_globalflag"):
            self._emit(key, "alert", "P2 SilentProcessExit/GlobalFlag", [reason])
        elif name == "werfault_child":
            self._emit(key, "hunt", "P4 WerFault child in user path", [reason])
        elif name == "untrusted_path":
            self._emit(key, "hunt", "A unsigned user-path binary", [reason])
        elif name == "audio_capture":
            self._emit(key, "hunt", "AU1 audio capture by non-media process", [reason])

        lw, aw = self.cfg["loader_window"], self.cfg["audio_window"]
        if recent("exec_mem", lw) and recent("exec_run", lw):
            self._emit(key, "alert", "D loader chain", [sig["exec_mem"][1], sig["exec_run"][1]])
        if recent("audio_capture", aw) and recent("exec_mem", aw) and recent("exec_run", aw):
            self._emit(key, "alert", "AU2 audio capture + loader chain",
                       [sig["audio_capture"][1], sig["exec_mem"][1], sig["exec_run"][1]])

    def run(self, events):
        for e in events:
            self.feed(e)
        return self.results
