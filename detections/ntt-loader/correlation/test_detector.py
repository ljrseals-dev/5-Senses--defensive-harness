"""Run: python -m pytest detections/ntt-loader/correlation -q   (EXPERIMENTAL)"""
import os, sys
sys.path.insert(0, os.path.dirname(__file__))
from detector import MemoryThreatDetector

G = "guid-1"
def ev(t, **k): return {"type": t, "process_guid": G, "ts": k.pop("ts", 0), **k}

def test_single_signal_never_alerts():
    d = MemoryThreatDetector()
    assert d.run([ev("thread_create", start_module="", source_image="C:\\x\\a.exe")]) == []

def test_rx_plus_unbacked_thread_alerts_once():
    d = MemoryThreatDetector()
    evs = [ev("memory_protection_change", new_protection="PAGE_EXECUTE_READ", region_type="Private", image_name="a.exe", ts=1),
           ev("thread_create", start_module="", source_image="C:\\x\\a.exe", ts=5),
           ev("thread_create", start_module="", source_image="C:\\x\\a.exe", ts=6)]
    assert len(d.run(evs)) == 1

def test_signals_outside_window_do_not_combine():
    d = MemoryThreatDetector()
    evs = [ev("memory_protection_change", new_protection="PAGE_EXECUTE_READ", region_type="Private", image_name="a.exe", ts=0),
           ev("thread_create", start_module="", source_image="C:\\x\\a.exe", ts=500)]
    assert d.run(evs) == []

def test_jit_process_is_ignored():
    d = MemoryThreatDetector()
    evs = [ev("memory_protection_change", new_protection="PAGE_EXECUTE_READ", region_type="Private", image_name="C:\\p\\chrome.exe"),
           ev("thread_create", start_module="", source_image="C:\\p\\chrome.exe")]
    assert d.run(evs) == []
