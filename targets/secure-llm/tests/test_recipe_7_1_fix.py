"""Tests for the Recipe 7.1 anti-rollback fix (EXPERIMENTAL). Needs the `cryptography` package."""
import json, os, stat, struct, sys
import pytest

pytest.importorskip("cryptography")
import recipe_7_1_safetensors_encryption as r7

E = r7.SafetensorsEncryptor


def _model(tmp_path):
    p = tmp_path / "m.safetensors"
    hdr = json.dumps({"t": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}).encode()
    p.write_bytes(struct.pack("<Q", len(hdr)) + hdr + os.urandom(16))
    return p


def _edit_manifest(src, dst, **changes):
    raw = src.read_bytes()
    n = struct.unpack("<Q", raw[:8])[0]
    man = json.loads(raw[8:8 + n]); ct = raw[8 + n:]
    man.update(changes)
    mb = json.dumps(man, indent=2).encode()
    dst.write_bytes(struct.pack("<Q", len(mb)) + mb + ct)


def _device(secret, epoch):
    d = E(secret); d.nvram = struct.pack("<Q", epoch); d._current_epoch = epoch
    return d


def test_roundtrip(tmp_path):
    pt, sec = _model(tmp_path), os.urandom(32)
    m = E(sec).encrypt(str(pt), str(tmp_path / "e"))
    assert E(sec).decrypt(str(tmp_path / "e"), str(tmp_path / "o"), expected_manifest=m) == pt.read_bytes()


def test_original_bypass_editing_epoch_is_rejected(tmp_path):
    """The reproduced defect: raising the epoch in the unauthenticated header used to defeat the rollback check."""
    pt, sec = _model(tmp_path), os.urandom(32)
    E(sec).encrypt(str(pt), str(tmp_path / "e"))
    _edit_manifest(tmp_path / "e", tmp_path / "t", epoch=99)
    with pytest.raises(ValueError, match="authentication failed"):
        _device(sec, 5).decrypt(str(tmp_path / "t"), str(tmp_path / "o"))


def test_plain_rollback_is_still_caught(tmp_path):
    pt, sec = _model(tmp_path), os.urandom(32)
    E(sec).encrypt(str(pt), str(tmp_path / "e"))
    with pytest.raises(ValueError, match="Rollback"):
        _device(sec, 5).decrypt(str(tmp_path / "e"), str(tmp_path / "o"))


@pytest.mark.parametrize("field,value", [("plaintext_hash", "sha256:" + "0" * 64), ("original_size", 1),
                                         ("nonce", "00" * 12), ("salt", "11" * 32), ("version", "9.9")])
def test_every_authenticated_field_is_protected(tmp_path, field, value):
    pt, sec = _model(tmp_path), os.urandom(32)
    E(sec).encrypt(str(pt), str(tmp_path / "e"))
    _edit_manifest(tmp_path / "e", tmp_path / "t", **{field: value})
    with pytest.raises(ValueError):
        E(sec).decrypt(str(tmp_path / "t"), str(tmp_path / "o"))


def test_flipped_ciphertext_and_wrong_key_rejected(tmp_path):
    pt, sec = _model(tmp_path), os.urandom(32)
    E(sec).encrypt(str(pt), str(tmp_path / "e"))
    raw = bytearray((tmp_path / "e").read_bytes()); raw[-1] ^= 1; (tmp_path / "t").write_bytes(bytes(raw))
    with pytest.raises(ValueError):
        E(sec).decrypt(str(tmp_path / "t"), str(tmp_path / "o"))
    with pytest.raises(ValueError):
        E(os.urandom(32)).decrypt(str(tmp_path / "e"), str(tmp_path / "o"))


def test_counter_advances_after_success_and_not_after_failure(tmp_path):
    pt, sec = _model(tmp_path), os.urandom(32)
    a = E(sec); a.encrypt(str(pt), str(tmp_path / "e1")); a.encrypt(str(pt), str(tmp_path / "e2"))
    dev = E(sec); dev.decrypt(str(tmp_path / "e2"), str(tmp_path / "o"))
    assert dev._current_epoch == 2 and struct.unpack("<Q", dev.nvram)[0] == 2
    with pytest.raises(ValueError, match="Rollback"):
        dev.decrypt(str(tmp_path / "e1"), str(tmp_path / "o"))
    _edit_manifest(tmp_path / "e1", tmp_path / "t", epoch=50)
    fresh = E(sec)
    with pytest.raises(ValueError):
        fresh.decrypt(str(tmp_path / "t"), str(tmp_path / "o"))
    assert fresh._current_epoch == 0


def test_manifest_length_is_capped_and_truncation_refused(tmp_path):
    (tmp_path / "e").write_bytes(struct.pack("<Q", 10 ** 12) + b"x" * 20)
    with pytest.raises(ValueError, match="maximum"):
        E(os.urandom(32)).decrypt(str(tmp_path / "e"), str(tmp_path / "o"))
    (tmp_path / "f").write_bytes(struct.pack("<Q", 500) + b"{}")
    with pytest.raises(ValueError):
        E(os.urandom(32)).decrypt(str(tmp_path / "f"), str(tmp_path / "o"))


def test_same_epoch_can_be_decrypted_again(tmp_path):
    pt, sec = _model(tmp_path), os.urandom(32)
    E(sec).encrypt(str(pt), str(tmp_path / "e"))
    dev = E(sec)
    dev.decrypt(str(tmp_path / "e"), str(tmp_path / "o")); dev.decrypt(str(tmp_path / "e"), str(tmp_path / "o2"))


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_decrypted_weights_are_owner_only(tmp_path):      # NOT verified in the authoring sandbox (os.open blocked there)
    pt, sec = _model(tmp_path), os.urandom(32)
    E(sec).encrypt(str(pt), str(tmp_path / "e"))
    E(sec).decrypt(str(tmp_path / "e"), str(tmp_path / "o"))
    assert stat.S_IMODE((tmp_path / "o").stat().st_mode) == 0o600


def test_aad_is_deterministic_and_field_sensitive():
    base = E._aad("1.0", 3, b"s" * 32, b"n" * 12, "sha256:aa", 10)
    assert base == E._aad("1.0", 3, b"s" * 32, b"n" * 12, "sha256:aa", 10)
    assert base != E._aad("1.0", 4, b"s" * 32, b"n" * 12, "sha256:aa", 10)


def test_repos_own_demo_still_runs():
    r7.demonstrate_encryption()
