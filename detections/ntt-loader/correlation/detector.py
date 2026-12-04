"""Per-process correlation (EXPERIMENTAL). Alert = (B or B2) AND (C or G) within the window, score >= threshold. Field names are placeholders for your EDR schema.
Keeps state in memory only. Writes nothing to disk. Prints alerts to the screen."""
from __future__ import annotations
import time
from collections import defaultdict

CONFIG = {
    "suspicious_paths": ["\\users\\", "\\appdata\\local\\temp\\", "\\downloads\\", "\\desktop\\"],
    "jit_allowlist": ["\\chrome.exe", "\\msedge.exe", "\\firefox.exe", "\\java.exe", "\\node.exe", "\\dotnet.exe"],
    "thread_exemptions": ["\\csrss.exe", "\\msmpeng.exe"],
    "callback_apis": ["EnumDesktopsA", "EnumDesktopsW", "EnumWindows", "EnumChildWindows", "EnumSystemLocalesA", "EnumTimeFormatsA"],
    "entropy_threshold": 7.5,
    "alert_threshold": 70,
    "window_seconds": 60,
}


class MemoryThreatDetector:
    def __init__(self, config=None):
        self.config = config or CONFIG
        self.window = self.config.get("window_seconds", 60)
        self.state = defaultdict(lambda: {"signals": {}, "alerted": False})
        self.alerts = []

    def classify(self, e):
        t, cfg = e.get("type"), self.config
        if t == "process_create":
            path = e.get("image_path", "").lower()
            if any(p in path for p in cfg["suspicious_paths"]) and not e.get("is_signed", False):
                return ("untrusted_path", 20, f"Unsigned binary in user-writable path: {path}")
        elif t == "memory_protection_change":
            img = e.get("image_name", "").lower()
            if ("EXECUTE" in e.get("new_protection", "") and e.get("region_type") == "Private"
                    and not any(j in img for j in cfg["jit_allowlist"])):
                return ("rx_private", 35, f"Private memory made executable in {img}")
        elif t == "memory_allocation":
            img = e.get("image_name", "").lower()
            if ("EXECUTE" in e.get("protection", "") and e.get("region_type") == "Private"
                    and not any(j in img for j in cfg["jit_allowlist"])):
                return ("exec_alloc", 35, f"Private allocation created executable in {img}")
        elif t == "api_call":
            img = e.get("image_name", "").lower()
            api = e.get("api_name", "")
            if (api in cfg["callback_apis"] and not e.get("callback_module")
                    and e.get("callback_region_type") == "Private"
                    and not any(x in img for x in cfg["thread_exemptions"])):
                return ("callback_unbacked", 35, f"Callback API {api} called with unbacked pointer in {img}")
        elif t == "thread_create":
            src = e.get("source_image", "").lower()
            if not e.get("start_module") and not any(x in src for x in cfg["thread_exemptions"]):
                return ("unbacked_thread", 35, f"Thread started in unbacked memory ({src})")
        elif t == "memory_scan":
            if e.get("entropy", 0) > cfg["entropy_threshold"] and e.get("matched_yara_patterns"):
                return ("scan_hit", 25, "High-entropy region with YARA hit")
        return None

    def analyze_event(self, e):
        key = e.get("process_guid") or e.get("pid") or e.get("image_path", "unknown")
        now = e.get("ts", time.time())
        st = self.state[key]
        st["signals"] = {k: v for k, v in st["signals"].items() if now - v[1] <= self.window}
        hit = self.classify(e)
        if hit:
            name, pts, reason = hit
            st["signals"][name] = (pts, now, reason)  # each signal type counts once
        score = sum(p for p, _, _ in st["signals"].values())
        return key, score, [r for _, _, r in st["signals"].values()]

    def run(self, events):
        for e in events:
            key, score, reasons = self.analyze_event(e)
            st = self.state[key]
            sig = set(st["signals"])
            exec_mem = bool(sig & {"rx_private", "exec_alloc"})       # B or B2
            exec_run = bool(sig & {"unbacked_thread", "callback_unbacked"})  # C or G
            if exec_mem and exec_run and score >= self.config["alert_threshold"] and not st["alerted"]:
                st["alerted"] = True
                alert = {"process": key, "score": score, "reasons": reasons}
                self.alerts.append(alert)
                print(f"[!] High-risk behavior chain on {key} (score {score})")
                for r in reasons:
                    print(f"    - {r}")
        return self.alerts
