"""Detector v2 (EXPERIMENTAL). Per-process, windowed, in memory only; writes nothing to disk, prints nothing.

Families implemented
  loader      (B/B2 exec memory) AND (C/G unbacked execution)            window: loader_window
  persistence P1 IFEO Debugger, P2 SilentProcessExit/GlobalFlag, P3 accessibility target, P4 WerFault child
  injection   I1a remote thread at LoadLibrary (alone or with remote RWX alloc + write), I1b global hook + foreign unsigned load
  acoustic    AU1 audio capture (hunt), AU2 audio capture + loader chain
Tiers: "alert" (correlated or high-signal) and "hunt" (single low-confidence lead).
All field names are placeholders for your EDR schema. Nothing here is validated on real telemetry.
"""
from __future__ import annotations

from collections import OrderedDict
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .config import DEFAULT_CONFIG

Hit = Tuple[str, str]          # (signal name, human-readable reason)
Result = Dict[str, object]     # {"tier", "rule", "process", "reasons", "detail"}


def _has(img: str, needles: Iterable[str]) -> bool:
    return any(n in img for n in needles)


class DetectorV2:
    """Feed events with feed()/run(). Alerts are returned; pass on_result to receive them as they occur."""

    def __init__(self, cfg: Optional[dict] = None, on_result: Optional[Callable[[Result], None]] = None):
        self.cfg = cfg or DEFAULT_CONFIG
        self.on_result = on_result
        self._state: "OrderedDict[str, dict]" = OrderedDict()
        self.results: List[Result] = []
        self._last_ts = 0.0

    # ------------------------------------------------------------------ classification
    def _classify(self, e: dict) -> List[Hit]:
        """Return every signal this single event contributes (possibly none)."""
        c, t = self.cfg, e.get("type")
        img = (e.get("image_name") or e.get("image_path") or "").lower()
        hits: List[Hit] = []

        if t == "process_create":
            if e.get("parent_image", "").lower().endswith("\\werfault.exe") and _has(img, c["suspicious_paths"]):
                hits.append(("werfault_child", f"WerFault spawned user-path process: {img}"))
            if _has(img, c["suspicious_paths"]) and not e.get("is_signed", False):
                hits.append(("untrusted_path", f"Unsigned binary in user-writable path: {img}"))

        elif t == "memory_protection_change":
            if "EXECUTE" in e.get("new_protection", "") and e.get("region_type") == "Private" \
                    and not _has(img, c["jit_allowlist"]):
                hits.append(("exec_mem", f"Private memory made executable in {img}"))

        elif t == "memory_allocation":
            if "EXECUTE" in e.get("protection", "") and e.get("region_type") == "Private" \
                    and not _has(img, c["jit_allowlist"]):
                hits.append(("exec_mem", f"Private allocation created executable in {img}"))

        elif t == "thread_create":
            src = e.get("source_image", "").lower()
            if not e.get("start_module") and not _has(src, c["thread_exemptions"]):
                hits.append(("exec_run", f"Thread started in unbacked memory ({src})"))

        elif t == "remote_thread":
            fn = (e.get("start_function") or "").lower()
            if fn in c["load_library_names"]:
                hits.append(("remote_loadlib_thread", f"Remote thread at {e.get('start_function')} from {img}"))
            elif _has(img, c["suspicious_paths"]):
                hits.append(("remote_thread_userpath", f"Remote thread from user-path binary {img}"))

        elif t == "image_load":
            loaded = e.get("image_loaded", "").lower()
            if (not e.get("is_signed", False) and e.get("loaded_into_foreign_process", False)
                    and _has(loaded, tuple(c["suspicious_paths"]) + ("\\evil",))):
                hits.append(("foreign_unsigned_load",
                             f"Unsigned module {e.get('image_loaded')} loaded into a process that did not start it"))

        elif t == "audio_stream_open":
            if e.get("direction") == "capture" and not _has(img, c["audio_allowlist"]):
                hits.append(("audio_capture", f"Audio capture opened by {img}"))

        elif t == "registry_set":
            hits.extend(self._classify_registry(e.get("target_object", "")))

        elif t == "api_call":
            hits.extend(self._classify_api(e, img))
        return hits

    def _classify_api(self, e: dict, img: str) -> List[Hit]:
        api, c = e.get("api_name"), self.cfg
        cross = bool(e.get("target_process_guid")) and e.get("target_process_guid") != e.get("process_guid")
        if api == "VirtualAllocEx" and cross and "EXECUTE" in e.get("protection", ""):
            return [("remote_rwx_alloc", f"Cross-process executable allocation by {img}")]
        if api == "WriteProcessMemory" and cross:
            return [("remote_write", f"Cross-process memory write by {img}")]
        if api in ("SetWindowsHookExA", "SetWindowsHookExW"):
            if e.get("thread_id") == 0 and not e.get("is_signed", False):
                return [("global_hook", f"Global hook installed by unsigned binary {img}")]
            return []
        if api in c["callback_apis"] and not e.get("callback_module") and e.get("callback_region_type") == "Private":
            return [("exec_run", f"Callback API {api} with unbacked pointer in {img}")]
        return []

    def _classify_registry(self, target: str) -> List[Hit]:
        low = target.lower()
        ifeo = "\\image file execution options\\" in low
        if ifeo and low.endswith("\\debugger"):
            kind = "access_ifeo" if _has(low, self.cfg["access_binaries"]) else "ifeo_debugger"
            return [(kind, f"IFEO Debugger set: {target}")]
        if "\\silentprocessexit\\" in low and (low.endswith("\\monitorprocess") or low.endswith("\\reportingmode")):
            return [("silent_exit", f"SilentProcessExit configured: {target}")]
        if ifeo and low.endswith("\\globalflag"):
            return [("ifeo_globalflag", f"IFEO GlobalFlag set: {target}")]
        return []

    # ------------------------------------------------------------------ state
    def _slot(self, key: str, now: float) -> dict:
        st = self._state.get(key)
        if st is None:
            st = {"sig": {}, "fired": set(), "seen": now}
            self._state[key] = st
        else:
            self._state.move_to_end(key)
        st["seen"] = now
        return st

    def _evict(self, now: float) -> None:
        ttl, cap = self.cfg["state_ttl"], self.cfg["max_processes"]
        while self._state:
            oldest_key, oldest = next(iter(self._state.items()))
            if now - oldest["seen"] > ttl or len(self._state) > cap:
                del self._state[oldest_key]
            else:
                break

    def _emit(self, key: str, st: dict, tier: str, rule: str, reasons: List[str], detail: str = "") -> None:
        token = (rule, detail)                      # dedupe per rule AND per specific target, not per rule alone
        if token in st["fired"]:
            return
        st["fired"].add(token)
        result: Result = {"tier": tier, "rule": rule, "process": key, "reasons": list(reasons), "detail": detail}
        self.results.append(result)
        if self.on_result:
            self.on_result(result)

    # ------------------------------------------------------------------ main entry points
    def feed(self, e: dict) -> None:
        key = str(e.get("process_guid") or e.get("pid") or e.get("image_path") or "unknown")
        now = float(e.get("ts", self._last_ts))     # no wall clock: missing ts reuses the last seen time
        self._last_ts = max(self._last_ts, now)
        self._evict(now)
        hits = self._classify(e)
        if not hits:
            return
        st = self._slot(key, now)
        horizon = max(self.cfg["audio_window"], self.cfg["loader_window"], self.cfg["injection_window"])
        st["sig"] = {k: v for k, v in st["sig"].items() if now - v[0] <= horizon}
        for name, reason in hits:
            st["sig"][name] = (now, reason, e.get("target_object", "") or e.get("image_loaded", "") or "")
        sig = st["sig"]

        def recent(n: str, w: float) -> bool:
            return n in sig and now - sig[n][0] <= w

        def why(n: str) -> str:
            return sig[n][1]

        for name, reason in hits:
            detail = sig[name][2]
            if name == "access_ifeo":      self._emit(key, st, "alert", "P3 accessibility IFEO", [reason], detail)
            elif name == "ifeo_debugger":  self._emit(key, st, "alert", "P1 IFEO Debugger", [reason], detail)
            elif name in ("silent_exit", "ifeo_globalflag"):
                self._emit(key, st, "alert", "P2 SilentProcessExit/GlobalFlag", [reason], detail)
            elif name == "werfault_child": self._emit(key, st, "hunt", "P4 WerFault child in user path", [reason])
            elif name == "untrusted_path": self._emit(key, st, "hunt", "A unsigned user-path binary", [reason])
            elif name == "audio_capture":  self._emit(key, st, "hunt", "AU1 audio capture by non-media process", [reason])
            elif name == "remote_thread_userpath":
                self._emit(key, st, "hunt", "I1a-hunt remote thread from user-path binary", [reason])

        lw, iw, aw = self.cfg["loader_window"], self.cfg["injection_window"], self.cfg["audio_window"]

        if recent("remote_loadlib_thread", iw):
            if recent("remote_rwx_alloc", iw) and recent("remote_write", iw):
                self._emit(key, st, "alert", "I1a classic DLL injection chain",
                           [why("remote_rwx_alloc"), why("remote_write"), why("remote_loadlib_thread")])
            else:
                self._emit(key, st, "alert", "I1a remote thread at LoadLibrary", [why("remote_loadlib_thread")])
        if recent("global_hook", iw):
            self._emit(key, st, "hunt", "I1b global hook by unsigned binary", [why("global_hook")])
            if recent("foreign_unsigned_load", iw):
                self._emit(key, st, "alert", "I1b hook-based DLL injection",
                           [why("global_hook"), why("foreign_unsigned_load")])
        if recent("exec_mem", lw) and recent("exec_run", lw):
            self._emit(key, st, "alert", "D loader chain", [why("exec_mem"), why("exec_run")])
        if recent("audio_capture", aw) and recent("exec_mem", aw) and recent("exec_run", aw):
            self._emit(key, st, "alert", "AU2 audio capture + loader chain",
                       [why("audio_capture"), why("exec_mem"), why("exec_run")])

    def run(self, events: Iterable[dict]) -> List[Result]:
        for e in events:
            self.feed(e)
        return self.results

    @property
    def tracked_processes(self) -> int:
        return len(self._state)
