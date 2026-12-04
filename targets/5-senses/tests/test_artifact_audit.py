"""Tests for artifact_audit (EXPERIMENTAL). Place at tests/test_artifact_audit.py in the 5-Senses repo.
Uses only tmp_path; no network, no logging. Builds minimal snapshot directories by hand."""
import hashlib, json
import pytest
from pathlib import Path
from body_of_secrets.security.artifact_audit import audit_snapshot, audit_current, MAX_BYTES  # adjust path if you place it elsewhere


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_snapshot(root: Path, name="v001"):
    d = root / name
    d.mkdir(parents=True)
    (d / "ngram_music.json").write_text(json.dumps({"schema": 1, "order": 3, "vocab": [], "counts": []}), encoding="utf-8")
    (d / "hopfield_patterns.json").write_text(json.dumps({"schema": 1, "max_patterns": 10, "dimensions": 8, "patterns": []}), encoding="utf-8")
    (d / "corpus.txt").write_text("c4 d4\n", encoding="utf-8")
    (d / "provenance.jsonl").write_text("", encoding="utf-8")
    (d / "corpus_hash.txt").write_text(_sha(b"c4 d4\n") + "\n", encoding="ascii")
    (d / "metadata.json").write_text(json.dumps({"schema": 1, "version": name}), encoding="utf-8")
    return d


def test_clean_snapshot_passes_non_strict(tmp_path):
    d = make_snapshot(tmp_path)
    r = audit_snapshot(d, strict=False)
    assert r.passed and not r.errors


def test_missing_pin_is_a_warning_and_fails_strict(tmp_path):
    d = make_snapshot(tmp_path)
    r = audit_snapshot(d, strict=True)
    assert not r.passed and any("no external pin" in w for w in r.warnings)


def test_correct_pin_passes_strict(tmp_path):
    d = make_snapshot(tmp_path)
    pin = _sha((d / "metadata.json").read_bytes())
    r = audit_snapshot(d, pinned_metadata_sha256=pin, strict=True)
    assert r.passed and r.pinned is True


def test_wrong_pin_fails(tmp_path):
    d = make_snapshot(tmp_path)
    r = audit_snapshot(d, pinned_metadata_sha256="0" * 64)
    assert not r.passed and r.pinned is False


def test_coordinated_swap_is_caught_only_by_the_pin(tmp_path):
    """Replace a file AND rewrite metadata hashes so internal consistency still holds; only the external pin notices."""
    d = make_snapshot(tmp_path)
    pin = _sha((d / "metadata.json").read_bytes())
    (d / "corpus.txt").write_text("evil\n", encoding="utf-8")
    (d / "metadata.json").write_text(json.dumps({"schema": 1, "version": "v001", "swapped": True}), encoding="utf-8")
    assert audit_snapshot(d, strict=False).passed          # internally consistent: still passes without a pin
    assert not audit_snapshot(d, pinned_metadata_sha256=pin).passed


def test_forbidden_extension_rejected(tmp_path):
    d = make_snapshot(tmp_path)
    (d / "weights.pt").write_bytes(b"x")
    r = audit_snapshot(d, strict=False)
    assert not r.passed and any("forbidden extension" in e for e in r.errors)


@pytest.mark.parametrize("name", ["loader.py", "x.dll", "model.pkl", "a.npz"])
def test_other_forbidden_extensions(tmp_path, name):
    d = make_snapshot(tmp_path)
    (d / name).write_bytes(b"x")
    assert not audit_snapshot(d, strict=False).passed


def test_unrecognised_file_is_warning_not_error(tmp_path):
    d = make_snapshot(tmp_path)
    (d / "notes.md").write_text("hi", encoding="utf-8")
    r = audit_snapshot(d, strict=False)
    assert r.passed and any("unrecognised" in w for w in r.warnings)


def test_oversized_file_rejected(tmp_path, monkeypatch):
    from body_of_secrets.security import artifact_audit as m
    monkeypatch.setitem(m.MAX_BYTES, "corpus.txt", 4)
    d = make_snapshot(tmp_path)
    r = m.audit_snapshot(d, strict=False)
    assert not r.passed and any("cap" in e for e in r.errors)


def test_missing_required_file_rejected(tmp_path):
    d = make_snapshot(tmp_path)
    (d / "hopfield_patterns.json").unlink()
    assert not audit_snapshot(d, strict=False).passed


def test_invalid_json_rejected(tmp_path):
    d = make_snapshot(tmp_path)
    (d / "ngram_music.json").write_text("{not json", encoding="utf-8")
    assert not audit_snapshot(d, strict=False).passed


def test_deeply_nested_json_rejected(tmp_path):
    d = make_snapshot(tmp_path)
    nested = "[" * 80 + "]" * 80
    (d / "hopfield_patterns.json").write_text('{"schema":1,"x":' + nested + "}", encoding="utf-8")
    assert not audit_snapshot(d, strict=False).passed


def test_top_level_array_rejected(tmp_path):
    d = make_snapshot(tmp_path)
    (d / "ngram_music.json").write_text("[1,2,3]", encoding="utf-8")
    assert not audit_snapshot(d, strict=False).passed


def test_suspicious_marker_is_only_a_warning(tmp_path):
    d = make_snapshot(tmp_path)
    (d / "ngram_music.json").write_text(json.dumps({"schema": 1, "note": "uses eval( in a joke"}), encoding="utf-8")
    r = audit_snapshot(d, strict=False)
    assert r.passed and any("eval(" in w for w in r.warnings)


@pytest.mark.skipif(__import__("sys").platform == "win32", reason="symlinks need privileges on Windows")
def test_symlink_file_rejected(tmp_path):
    d = make_snapshot(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    (d / "corpus.txt").unlink()
    (d / "corpus.txt").symlink_to(outside)
    r = audit_snapshot(d, strict=False)
    assert not r.passed and any("symbolic link" in e for e in r.errors)


def test_subdirectory_rejected(tmp_path):
    d = make_snapshot(tmp_path)
    (d / "extra").mkdir()
    assert not audit_snapshot(d, strict=False).passed


def test_rollback_below_minimum_version_rejected(tmp_path):
    d = make_snapshot(tmp_path, "v003")
    assert not audit_snapshot(d, min_epoch=5, strict=False).passed
    assert audit_snapshot(d, min_epoch=3, strict=False).passed


def test_audit_current_follows_pointer(tmp_path):
    make_snapshot(tmp_path, "v002")
    (tmp_path / "CURRENT").write_text("v002\n", encoding="ascii")
    assert audit_current(tmp_path).passed


def test_audit_current_rejects_bad_pointer(tmp_path):
    make_snapshot(tmp_path, "v002")
    (tmp_path / "CURRENT").write_text("../../etc\n", encoding="ascii")
    r = audit_current(tmp_path)
    assert not r.passed


def test_audit_current_missing_pointer(tmp_path):
    assert not audit_current(tmp_path).passed
