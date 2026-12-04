"""Loader-chain regression tests (EXPERIMENTAL). Originally written for the v1 detector; now run against DetectorV2.
Run: python -m pytest tests -q"""
from harness.detector_v2 import DetectorV2

G = "guid-1"
def ev(t, **k): return {"type": t, "process_guid": G, "ts": k.pop("ts", 0), **k}

def _alerts(d, events):
    """v1 returned alert results only; v2 also returns hunting leads. Filter to alerts to keep the original intent."""
    return [r for r in d.run(events) if r["tier"] == "alert"]


def test_single_signal_never_alerts():
    d = DetectorV2()
    assert _alerts(d, [ev("thread_create", start_module="", source_image="C:\\x\\a.exe")]) == []

def test_rx_plus_unbacked_thread_alerts_once():
    d = DetectorV2()
    evs = [ev("memory_protection_change", new_protection="PAGE_EXECUTE_READ", region_type="Private", image_name="a.exe", ts=1),
           ev("thread_create", start_module="", source_image="C:\\x\\a.exe", ts=5),
           ev("thread_create", start_module="", source_image="C:\\x\\a.exe", ts=6)]
    assert len(_alerts(d, evs)) == 1

def test_signals_outside_window_do_not_combine():
    d = DetectorV2()
    evs = [ev("memory_protection_change", new_protection="PAGE_EXECUTE_READ", region_type="Private", image_name="a.exe", ts=0),
           ev("thread_create", start_module="", source_image="C:\\x\\a.exe", ts=500)]
    assert _alerts(d, evs) == []

def test_jit_process_is_ignored():
    d = DetectorV2()
    evs = [ev("memory_protection_change", new_protection="PAGE_EXECUTE_READ", region_type="Private", image_name="C:\\p\\chrome.exe"),
           ev("thread_create", start_module="", source_image="C:\\p\\chrome.exe")]
    assert _alerts(d, evs) == []


def test_rwx_alloc_plus_callback_alerts():
    """RC5/DFT style: RWX at allocation, run via EnumDesktopsA callback (no thread, no protection change)."""
    d = DetectorV2()
    evs = [ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe", ts=1),
           ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="a.exe", ts=3)]
    assert len(_alerts(d, evs)) == 1

def test_rw_then_rx_plus_callback_alerts():
    """Trivium style: protection change to RX, then callback."""
    d = DetectorV2()
    evs = [ev("memory_protection_change", new_protection="PAGE_EXECUTE_READ", region_type="Private", image_name="a.exe", ts=1),
           ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="a.exe", ts=3)]
    assert len(_alerts(d, evs)) == 1

def test_callback_alone_does_not_alert():
    d = DetectorV2()
    evs = [ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="a.exe")]
    assert _alerts(d, evs) == []

def test_exec_alloc_alone_does_not_alert():
    d = DetectorV2()
    evs = [ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe")]
    assert _alerts(d, evs) == []

def test_callback_backed_by_image_is_ignored():
    """EnumWindows with a normal in-image callback must not count."""
    d = DetectorV2()
    evs = [ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe", ts=1),
           ev("api_call", api_name="EnumWindows", callback_module="a.exe", callback_region_type="Image", image_name="a.exe", ts=2)]
    assert _alerts(d, evs) == []

def test_non_callback_api_is_ignored():
    d = DetectorV2()
    evs = [ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe", ts=1),
           ev("api_call", api_name="GetTickCount", callback_module="", callback_region_type="Private", image_name="a.exe", ts=2)]
    assert _alerts(d, evs) == []

def test_jit_alloc_is_ignored():
    d = DetectorV2()
    evs = [ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="C:\\p\\chrome.exe", ts=1),
           ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="C:\\p\\chrome.exe", ts=2)]
    assert _alerts(d, evs) == []
