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
    """A WerFault child in a user path is a hunting lead, never an alert. Signed here so only P4 applies."""
    d = DetectorV2()
    r = d.run([ev("process_create", image_path=r"C:\Users\x\hack.exe", parent_image=r"C:\Windows\System32\WerFault.exe", is_signed=True)])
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
    assert FAMILIES["acoustic"]["evidence"] == "ABSTRACT"
    assert all(f["evidence"] for f in FAMILIES.values())


# ---- injection (built from READ posts injection-2 and injection-7) ----
def _inj_chain(ts0=0):
    return [
        ev("api_call", api_name="VirtualAllocEx", protection="PAGE_EXECUTE_READWRITE", target_process_guid="victim", image_name="inj.exe", ts=ts0),
        ev("api_call", api_name="WriteProcessMemory", target_process_guid="victim", image_name="inj.exe", ts=ts0 + 1),
        ev("remote_thread", start_function="LoadLibraryA", image_name="inj.exe", ts=ts0 + 2),
    ]

def test_classic_dll_injection_chain_alerts():
    d = DetectorV2()
    assert "I1a classic DLL injection chain" in rules(d.run(_inj_chain()), "alert")

def test_remote_thread_at_loadlibrary_alone_alerts():
    d = DetectorV2()
    r = d.run([ev("remote_thread", start_function="LoadLibraryW", image_name="inj.exe")])
    assert "I1a remote thread at LoadLibrary" in rules(r, "alert")

def test_remote_thread_other_function_from_system_path_ignored():
    d = DetectorV2()
    assert d.run([ev("remote_thread", start_function="SomeOtherFn", image_name=r"C:\Windows\System32\x.exe")]) == []

def test_remote_thread_from_user_path_is_hunt_only():
    d = DetectorV2()
    r = d.run([ev("remote_thread", start_function="SomeOtherFn", image_name=r"C:\Users\x\a.exe")])
    assert rules(r, "hunt") == ["I1a-hunt remote thread from user-path binary"] and rules(r, "alert") == []

def test_same_process_alloc_is_not_remote():
    d = DetectorV2()
    r = d.run([ev("api_call", api_name="VirtualAllocEx", protection="PAGE_EXECUTE_READWRITE", target_process_guid=G, image_name="a.exe")])
    assert r == []

def test_injection_chain_outside_window_does_not_chain():
    d = DetectorV2()
    evs = _inj_chain()
    evs[2]["ts"] = 500
    assert "I1a classic DLL injection chain" not in rules(d.run(evs))

def test_global_hook_by_unsigned_binary_is_hunt_only():
    d = DetectorV2()
    r = d.run([ev("api_call", api_name="SetWindowsHookExA", thread_id=0, is_signed=False, image_name="hack.exe")])
    assert rules(r, "hunt") == ["I1b global hook by unsigned binary"] and rules(r, "alert") == []

def test_thread_specific_hook_ignored():
    d = DetectorV2()
    assert d.run([ev("api_call", api_name="SetWindowsHookExA", thread_id=1234, is_signed=False, image_name="hack.exe")]) == []

def test_signed_global_hook_ignored():
    d = DetectorV2()
    assert d.run([ev("api_call", api_name="SetWindowsHookExA", thread_id=0, is_signed=True, image_name="tool.exe")]) == []

def test_hook_plus_foreign_unsigned_load_alerts():
    d = DetectorV2()
    r = d.run([ev("api_call", api_name="SetWindowsHookExA", thread_id=0, is_signed=False, image_name="hack.exe", ts=0),
               ev("image_load", is_signed=False, loaded_into_foreign_process=True, image_loaded=r"C:\evil.dll", image_name="victim.exe", ts=3)])
    assert "I1b hook-based DLL injection" in rules(r, "alert")

def test_foreign_signed_load_alone_ignored():
    d = DetectorV2()
    assert d.run([ev("image_load", is_signed=True, loaded_into_foreign_process=True, image_loaded=r"C:\Windows\x.dll", image_name="v.exe")]) == []

def test_registry_marks_injection_as_read_and_built():
    from harness.families import FAMILIES
    assert FAMILIES["injection"]["evidence"] == "READ"
    assert FAMILIES["injection"]["rules"]["I1a remote thread at LoadLibrary"] == "BUILT"


# ---- regression tests for defects found in the code review (bugs 1-6) ----
def test_second_distinct_ifeo_target_alerts_again():
    """Bug: dedupe was per rule, so a second, different IFEO write by the same process was silently dropped."""
    d = DetectorV2()
    base = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\%s\Debugger"
    r = d.run([ev("registry_set", target_object=base % "a.exe", ts=0), ev("registry_set", target_object=base % "b.exe", ts=5)])
    assert len(rules(r, "alert")) == 2

def test_same_ifeo_target_twice_fires_once():
    d = DetectorV2()
    e = ev("registry_set", target_object=r"HKLM\...\Image File Execution Options\a.exe\Debugger")
    assert len(d.run([e, dict(e, ts=3)])) == 1

def test_werfault_child_unsigned_gives_both_hunts():
    """Bug: first matching branch returned, so the unsigned-user-path hunt was lost."""
    d = DetectorV2()
    r = d.run([ev("process_create", image_path=r"C:\Users\x\hack.exe", parent_image=r"C:\Windows\System32\WerFault.exe", is_signed=False)])
    assert set(rules(r, "hunt")) == {"P4 WerFault child in user path", "A unsigned user-path binary"}

def test_state_is_bounded_by_max_processes():
    """Bug: state grew without bound (2000 benign events left 2000 entries)."""
    from harness.config import DEFAULT_CONFIG
    cfg = dict(DEFAULT_CONFIG, max_processes=50, state_ttl=10**9)
    d = DetectorV2(cfg)
    for i in range(500):
        d.feed({"type": "registry_set", "process_guid": f"g{i}", "ts": i,
                "target_object": r"HKLM\...\Image File Execution Options\a.exe\Debugger"})
    assert d.tracked_processes <= 51

def test_idle_processes_expire_by_ttl():
    from harness.config import DEFAULT_CONFIG
    cfg = dict(DEFAULT_CONFIG, state_ttl=100)
    d = DetectorV2(cfg)
    d.feed({"type": "registry_set", "process_guid": "old", "ts": 0,
            "target_object": r"HKLM\...\Image File Execution Options\a.exe\Debugger"})
    d.feed({"type": "process_create", "process_guid": "new", "ts": 1000, "image_path": r"C:\Windows\x.exe", "is_signed": True})
    assert d.tracked_processes == 0 or d.tracked_processes == 1 and "old" not in d._state

def test_detector_prints_nothing(capsys):
    d = DetectorV2()
    d.run([ev("registry_set", target_object=r"HKLM\...\Image File Execution Options\a.exe\Debugger")])
    assert capsys.readouterr().out == ""

def test_on_result_callback_receives_results():
    got = []
    d = DetectorV2(on_result=got.append)
    d.run([ev("registry_set", target_object=r"HKLM\...\Image File Execution Options\a.exe\Debugger")])
    assert len(got) == 1 and got[0]["tier"] == "alert"

def test_missing_ts_does_not_use_wall_clock():
    """Bug: missing ts mixed wall-clock time with synthetic timestamps, breaking windows."""
    d = DetectorV2()
    r = d.run([{"type": "memory_allocation", "process_guid": G, "protection": "PAGE_EXECUTE_READWRITE", "region_type": "Private", "image_name": "a.exe", "ts": 5},
               {"type": "thread_create", "process_guid": G, "start_module": "", "source_image": "a.exe"}])
    assert "D loader chain" in rules(r, "alert")

def test_callback_api_alone_does_not_alert():
    d = DetectorV2()
    assert d.run([ev("api_call", api_name="EnumDesktopsA", callback_module="", callback_region_type="Private", image_name="a.exe")]) == []

def test_hook_api_with_thread_specific_id_does_not_fall_into_callback_branch():
    d = DetectorV2()
    assert d.run([ev("api_call", api_name="SetWindowsHookExA", thread_id=77, is_signed=False, image_name="a.exe")]) == []

def test_config_is_not_mutated_by_detector():
    from harness.config import DEFAULT_CONFIG
    before = repr(sorted(DEFAULT_CONFIG.items()))
    DetectorV2().run([ev("registry_set", target_object=r"HKLM\...\Image File Execution Options\a.exe\Debugger")])
    assert repr(sorted(DEFAULT_CONFIG.items())) == before
