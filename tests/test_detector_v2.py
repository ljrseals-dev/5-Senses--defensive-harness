"""v2 detector tests (EXPERIMENTAL). Synthetic events only; they check logic, not real detection.
Run: python -m pytest tests -q   (from the repo root)"""
from harness.detector_v2 import DetectorV2

G = "g1"
def ev(t, **k):
    return {"type": t, "process_guid": G, "ts": k.pop("ts", 0), **k}

def rules(results, tier=None):
    return [r["rule"] for r in results if tier is None or r["tier"] == tier]

# ---- persistence (built from READ posts pers-10 and pers-12) ----
def test_ifeo_debugger_alerts():
    d = DetectorV2()
    r = d.run([ev("registry_set", target_object=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\mspaint.exe\Debugger")])
    assert rules(r, "alert") == ["P1 IFEO Debugger"]

def test_sethc_ifeo_alerts_as_accessibility():
    d = DetectorV2()
    r = d.run([ev("registry_set", target_object=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger")])
    assert rules(r, "alert") == ["P3 accessibility IFEO"]

def test_silent_process_exit_monitor_alerts():
    d = DetectorV2()
    r = d.run([ev("registry_set", target_object=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\mspaint.exe\MonitorProcess")])
    assert rules(r, "alert") == ["P2 SilentProcessExit/GlobalFlag"]

def test_ifeo_globalflag_alerts():
    d = DetectorV2()
    r = d.run([ev("registry_set", target_object=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\mspaint.exe\GlobalFlag")])
    assert rules(r, "alert") == ["P2 SilentProcessExit/GlobalFlag"]

def test_unrelated_registry_write_ignored():
    d = DetectorV2()
    assert d.run([ev("registry_set", target_object=r"HKCU\Software\Vendor\Setting")]) == []

def test_werfault_child_is_hunt_only():
    d = DetectorV2()
    r = d.run([ev("process_create", image_path=r"C:\Users\x\hack.exe", parent_image=r"C:\Windows\System32\WerFault.exe", is_signed=False)])
    assert rules(r, "hunt") == ["P4 WerFault child in user path"] and rules(r, "alert") == []

def test_ifeo_repeat_fires_once():
    d = DetectorV2()
    e = ev("registry_set", target_object=r"HKLM\...\Image File Execution Options\mspaint.exe\Debugger")
    assert len(d.run([e, e])) == 1

# ---- loader chain regression ----
def test_loader_chain_alerts():
    d = DetectorV2()
    r = d.run([ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe", ts=1),
               ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="a.exe", ts=3)])
    assert "D loader chain" in rules(r, "alert")

def test_loader_chain_outside_window_does_not_alert():
    d = DetectorV2()
    r = d.run([ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe", ts=0),
               ev("thread_create", start_module="", source_image="a.exe", ts=500)])
    assert "D loader chain" not in rules(r)

def test_jit_loader_ignored():
    d = DetectorV2()
    r = d.run([ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name=r"C:\p\chrome.exe", ts=1),
               ev("thread_create", start_module="", source_image=r"C:\p\chrome.exe", ts=2)])
    assert r == []

# ---- acoustic (from ABSTRACT evidence only) ----
def test_audio_capture_alone_is_hunt_only():
    d = DetectorV2()
    r = d.run([ev("audio_stream_open", direction="capture", image_name=r"C:\Users\x\tool.exe")])
    assert rules(r, "hunt") == ["AU1 audio capture by non-media process"] and rules(r, "alert") == []

def test_audio_capture_by_allowlisted_app_ignored():
    d = DetectorV2()
    assert d.run([ev("audio_stream_open", direction="capture", image_name=r"C:\Program Files\Zoom\Zoom.exe")]) == []

def test_audio_playback_ignored():
    d = DetectorV2()
    assert d.run([ev("audio_stream_open", direction="render", image_name=r"C:\Users\x\tool.exe")]) == []

def test_audio_plus_loader_chain_alerts_within_5_min():
    d = DetectorV2()
    r = d.run([ev("audio_stream_open", direction="capture", image_name="a.exe", ts=0),
               ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe", ts=100),
               ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="a.exe", ts=110)])
    assert "AU2 audio capture + loader chain" in rules(r, "alert")

def test_audio_plus_loader_chain_outside_5_min_no_au2():
    d = DetectorV2()
    r = d.run([ev("audio_stream_open", direction="capture", image_name="a.exe", ts=0),
               ev("memory_allocation", protection="PAGE_EXECUTE_READWRITE", region_type="Private", image_name="a.exe", ts=400),
               ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="a.exe", ts=405)])
    assert "AU2 audio capture + loader chain" not in rules(r)

# ---- registry honesty ----
def test_registry_labels_unread_families():
    from harness.families import FAMILIES
    assert FAMILIES["injection"]["evidence"] == "ABSTRACT"
    assert FAMILIES["injection"]["rules"]["I1 cross-process write + remote thread"] == "SPEC"
    assert FAMILIES["acoustic"]["evidence"] == "ABSTRACT"
    assert all(f["evidence"] for f in FAMILIES.values())
