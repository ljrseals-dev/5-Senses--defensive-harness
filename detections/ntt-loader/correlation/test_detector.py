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


def test_rwx_alloc_plus_callback_alerts():
    """RC5/DFT style: RWX at allocation, run via EnumDesktopsA callback (no thread, no protection change)."""
    d = MemoryThreatDetector()
    evs = [ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe", ts=1),
           ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="a.exe", ts=3)]
    assert len(d.run(evs)) == 1

def test_rw_then_rx_plus_callback_alerts():
    """Trivium style: protection change to RX, then callback."""
    d = MemoryThreatDetector()
    evs = [ev("memory_protection_change", new_protection="PAGE_EXECUTE_READ", region_type="Private", image_name="a.exe", ts=1),
           ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="a.exe", ts=3)]
    assert len(d.run(evs)) == 1

def test_callback_alone_does_not_alert():
    d = MemoryThreatDetector()
    evs = [ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="a.exe")]
    assert d.run(evs) == []

def test_exec_alloc_alone_does_not_alert():
    d = MemoryThreatDetector()
    evs = [ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe")]
    assert d.run(evs) == []

def test_callback_backed_by_image_is_ignored():
    """EnumWindows with a normal in-image callback must not count."""
    d = MemoryThreatDetector()
    evs = [ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe", ts=1),
           ev("api_call", api_name="EnumWindows", callback_module="a.exe", callback_region_type="Image", image_name="a.exe", ts=2)]
    assert d.run(evs) == []

def test_non_callback_api_is_ignored():
    d = MemoryThreatDetector()
    evs = [ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe", ts=1),
           ev("api_call", api_name="GetTickCount", callback_module="", callback_region_type="Private", image_name="a.exe", ts=2)]
    assert d.run(evs) == []

def test_jit_alloc_is_ignored():
    d = MemoryThreatDetector()
    evs = [ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="C:\\p\\chrome.exe", ts=1),
           ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="C:\\p\\chrome.exe", ts=2)]
    assert d.run(evs) == []
