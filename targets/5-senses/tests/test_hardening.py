"""Tests for the hardening patch (EXPERIMENTAL, untested draft).

Place at tests/test_hardening.py. Covers: symlink rejection, size cap,
directory-import containment, and explicit remote-provider opt-in.
Writes only to pytest tmp_path. No logging, no network.

ASSUMPTIONS (verify against the real code before relying on these):
- IngestGate, IngestRejected, MAX_DOCUMENT_BYTES live in body_of_secrets.scan.gate
- ScanRecord fields match the constructor used in UnavailableScanner
- Archive(db_path) accepts a path and exposes count(), close(), import_text_file()
- Settings is a frozen dataclass built by Settings.from_env()
"""

from __future__ import annotations

import hashlib
import importlib
import os
import sys

import pytest

from body_of_secrets.scan import gate as gate_mod
from body_of_secrets.scan.gate import IngestGate, IngestRejected
from body_of_secrets.scan.models import ScanRecord


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
class CleanScanner:
    """Test scanner that reports 'clean' bound to the exact bytes it is given."""

    def scan(self, path, declared_ext):
        data = path.read_bytes()
        return ScanRecord(
            sha256=hashlib.sha256(data).hexdigest(),
            scanner="test-scanner",
            engine_version="1.0",
            sig_version="1.0",
            sig_age_hours=0,
            verdict="clean",
            detail="test",
            magic_type=gate_mod._magic_type(data),
            declared_extension=declared_ext or "",
            scanned_at="2026-01-01T00:00:00+00:00",
        )


@pytest.fixture
def gate():
    return IngestGate(CleanScanner())


# --------------------------------------------------------------------------
# Symlinks
# --------------------------------------------------------------------------
@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_gate_rejects_symlink(tmp_path, gate):
    target = tmp_path / "real.txt"
    target.write_text("hello world", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(IngestRejected, match="symbolic link"):
        gate.enforce(link, declared_ext=".txt")


def test_gate_accepts_regular_text_file(tmp_path, gate):
    f = tmp_path / "ok.txt"
    f.write_text("plain text", encoding="utf-8")
    record, data = gate.enforce(f, declared_ext=".txt")
    assert record.verdict == "clean"
    assert data == b"plain text"


# --------------------------------------------------------------------------
# Size cap
# --------------------------------------------------------------------------
def test_gate_rejects_oversized_document(tmp_path, gate, monkeypatch):
    monkeypatch.setattr(gate_mod, "MAX_DOCUMENT_BYTES", 100)
    f = tmp_path / "big.txt"
    f.write_bytes(b"a" * 101)
    with pytest.raises(IngestRejected, match="limit"):
        gate.enforce(f, declared_ext=".txt")


def test_gate_accepts_document_at_exact_limit(tmp_path, gate, monkeypatch):
    monkeypatch.setattr(gate_mod, "MAX_DOCUMENT_BYTES", 100)
    f = tmp_path / "edge.txt"
    f.write_bytes(b"a" * 100)
    record, data = gate.enforce(f, declared_ext=".txt")
    assert len(data) == 100


def test_gate_still_rejects_empty_file(tmp_path, gate):
    f = tmp_path / "empty.txt"
    f.write_bytes(b"")
    with pytest.raises(IngestRejected, match="empty"):
        gate.enforce(f, declared_ext=".txt")


# --------------------------------------------------------------------------
# Directory import containment (CLI)
# --------------------------------------------------------------------------
@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_cli_import_skips_symlink_escaping_root(tmp_path, monkeypatch, capsys):
    """A symlink inside the import folder pointing outside must not be imported."""
    from body_of_secrets.interface import cli
    from body_of_secrets.archive import Archive

    # Patch the archive so the test does not depend on a real scanner being wired in.
    imported: list[str] = []

    def fake_import(self, path, *, source=None):
        imported.append(str(path))
        return "doc_test"

    monkeypatch.setattr(Archive, "import_text_file", fake_import)

    outside = tmp_path / "outside.txt"
    outside.write_text("secret outside the import root", encoding="utf-8")

    root = tmp_path / "corpus"
    root.mkdir()
    (root / "good.txt").write_text("inside the root", encoding="utf-8")
    (root / "evil.txt").symlink_to(outside)

    args = type("A", (), {"db": str(tmp_path / "a.db"), "path": str(root), "source": None})()
    rc = cli._cmd_import(args)

    assert rc == 0
    names = [os.path.basename(p) for p in imported]
    assert "good.txt" in names
    assert "evil.txt" not in names


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_cli_import_refuses_symlink_path(tmp_path, capsys):
    from body_of_secrets.interface import cli

    target = tmp_path / "real.txt"
    target.write_text("x", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)

    args = type("A", (), {"db": str(tmp_path / "a.db"), "path": str(link), "source": None})()
    rc = cli._cmd_import(args)
    assert rc == 1
    assert "symbolic link" in capsys.readouterr().err


def test_cli_import_one_bad_file_does_not_abort(tmp_path, monkeypatch):
    from body_of_secrets.interface import cli
    from body_of_secrets.archive import Archive

    calls: list[str] = []

    def flaky_import(self, path, *, source=None):
        calls.append(path.name)
        if path.name == "bad.txt":
            raise RuntimeError("boom")
        return "doc_ok"

    monkeypatch.setattr(Archive, "import_text_file", flaky_import)

    root = tmp_path / "corpus"
    root.mkdir()
    (root / "a.txt").write_text("a", encoding="utf-8")
    (root / "bad.txt").write_text("b", encoding="utf-8")
    (root / "c.txt").write_text("c", encoding="utf-8")

    args = type("A", (), {"db": str(tmp_path / "a.db"), "path": str(root), "source": None})()
    assert cli._cmd_import(args) == 0
    assert calls == ["a.txt", "bad.txt", "c.txt"]  # all attempted, sorted order


# --------------------------------------------------------------------------
# Explicit provider opt-in
# --------------------------------------------------------------------------
PROVIDER_VARS = [
    "OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_API_KEY",
    "BOS_PROVIDER", "BOS_ALLOW_REMOTE", "BOS_LOAD_DOTENV",
]


def _reload_with_env(monkeypatch, **env):
    """Reload config + providers under a controlled environment."""
    for v in PROVIDER_VARS:
        monkeypatch.delenv(v, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    import body_of_secrets.config as config
    import body_of_secrets.brain.providers as providers
    importlib.reload(config)
    importlib.reload(providers)
    return config, providers


def test_api_key_alone_does_not_enable_remote_provider(monkeypatch):
    _, providers = _reload_with_env(monkeypatch, OPENAI_API_KEY="sk-fake")
    with pytest.raises(RuntimeError, match="disabled"):
        providers.default_provider()


def test_allow_remote_without_provider_choice_is_refused(monkeypatch):
    _, providers = _reload_with_env(
        monkeypatch, OPENAI_API_KEY="sk-fake", BOS_ALLOW_REMOTE="1"
    )
    with pytest.raises(RuntimeError, match="BOS_PROVIDER"):
        providers.default_provider()


def test_provider_choice_without_allow_remote_is_refused(monkeypatch):
    _, providers = _reload_with_env(
        monkeypatch, OPENAI_API_KEY="sk-fake", BOS_PROVIDER="openai"
    )
    with pytest.raises(RuntimeError, match="disabled"):
        providers.default_provider()


def test_explicit_opt_in_selects_requested_provider(monkeypatch):
    """Uses a stub so no vendor SDK is needed and no network is touched."""
    _, providers = _reload_with_env(
        monkeypatch,
        OPENAI_API_KEY="sk-fake", BOS_ALLOW_REMOTE="1", BOS_PROVIDER="openai",
    )
    sentinel = object()
    monkeypatch.setattr(providers, "OpenAICompatibleProvider", lambda: sentinel)
    assert providers.default_provider() is sentinel


def test_stray_dotenv_is_not_loaded_by_default(tmp_path, monkeypatch):
    """A .env in the working directory must not be read unless BOS_LOAD_DOTENV=1."""
    (tmp_path / ".env").write_text("OPENAI_API_KEY=sk-from-dotenv\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    config, _ = _reload_with_env(monkeypatch)
    assert config.SETTINGS.openai_api_key is None


def test_dotenv_loads_only_with_explicit_opt_in(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("OPENAI_API_KEY=sk-from-dotenv\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    config, _ = _reload_with_env(monkeypatch, BOS_LOAD_DOTENV="1")
    assert config.SETTINGS.openai_api_key == "sk-from-dotenv"
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)  # dotenv writes into os.environ
