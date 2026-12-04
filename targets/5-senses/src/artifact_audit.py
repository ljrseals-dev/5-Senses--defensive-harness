"""Artifact audit for 5-Senses state files (EXPERIMENTAL, untested against the real repo).

Adapted from Recipe 3.1 of the manuscript, narrowed to what 5-Senses actually stores:
JSON snapshots (ngram_music.json, hopfield_patterns.json, corpus.txt, provenance.jsonl, metadata.json).
The repo does not load pickle, safetensors or GGUF, so those checks are reduced to "reject if present".

Properties: standard library only, in memory, no logging, no writes. Callers decide what to print.
Place at body_of_secrets/security/artifact_audit.py (or any importable path).
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

# Recipe 3.1 forbidden list, kept: pickle-based and executable formats must never appear in a snapshot.
FORBIDDEN_EXTENSIONS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".npz", ".npy",
                        ".py", ".pyc", ".so", ".dll", ".dylib", ".exe"}
# Files a music snapshot is allowed to contain (matches SnapshotStore.verify's expected set, plus its sidecars).
ALLOWED_SNAPSHOT_FILES = {"ngram_music.json", "hopfield_patterns.json", "corpus.txt",
                          "provenance.jsonl", "metadata.json", "corpus_hash.txt"}
# Per-file size caps (bytes). Placeholders: tune to your real snapshots.
MAX_BYTES = {"ngram_music.json": 64 * 1024 * 1024, "hopfield_patterns.json": 16 * 1024 * 1024,
             "corpus.txt": 64 * 1024 * 1024, "provenance.jsonl": 64 * 1024 * 1024,
             "metadata.json": 1024 * 1024, "corpus_hash.txt": 1024}
MAX_JSON_DEPTH = 64
# Recipe 3.1 suspicious-pattern list. These are leads only: corpus text may contain them innocently.
SUSPICIOUS_PATTERNS = ["__reduce__", "__class__", "__import__", "eval(", "exec(", "subprocess",
                       "os.system", "os.popen", "importlib"]


@dataclass
class AuditResult:
    passed: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    pinned: Optional[bool] = None   # None = no external pin supplied


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _json_depth(obj, limit=MAX_JSON_DEPTH, _d=0) -> bool:
    """True if nesting depth stays within the limit. Iterative-safe for typical snapshot shapes."""
    if _d > limit:
        return False
    if isinstance(obj, dict):
        return all(_json_depth(v, limit, _d + 1) for v in obj.values())
    if isinstance(obj, list):
        return all(_json_depth(v, limit, _d + 1) for v in obj)
    return True


def audit_snapshot(directory, *, pinned_metadata_sha256: Optional[str] = None,
                   min_epoch: Optional[int] = None, strict: bool = True) -> AuditResult:
    """Audit one snapshot directory before SnapshotStore.load() reads it.

    pinned_metadata_sha256: SHA-256 of metadata.json obtained from a source an attacker who can write
        the snapshot directory cannot also change (a separate file, a signed note, a printed value).
        Without it, SnapshotStore's own hashes only prove the files agree with each other, not that
        the snapshot is the one you intended.
    min_epoch: smallest acceptable snapshot version number (anti-rollback), e.g. 12 rejects v001..v011.
    """
    d = Path(directory)
    errors: List[str] = []
    warnings: List[str] = []
    if not d.is_dir():
        return AuditResult(False, [f"not a directory: {d}"])
    if d.is_symlink():
        errors.append("snapshot directory is a symbolic link")

    names = set()
    for p in d.iterdir():
        names.add(p.name)
        if p.is_symlink():
            errors.append(f"symbolic link inside snapshot: {p.name}")
            continue
        if p.is_dir():
            errors.append(f"unexpected subdirectory: {p.name}")
            continue
        if p.suffix.lower() in FORBIDDEN_EXTENSIONS:
            errors.append(f"forbidden extension {p.suffix.lower()}: {p.name}")
        elif p.name not in ALLOWED_SNAPSHOT_FILES:
            warnings.append(f"unrecognised file: {p.name}")
        cap = MAX_BYTES.get(p.name)
        try:
            size = p.stat().st_size
        except OSError as exc:
            errors.append(f"cannot stat {p.name}: {exc}")
            continue
        if cap is not None and size > cap:
            errors.append(f"{p.name} is {size} bytes, over the {cap}-byte cap")
    missing = {"ngram_music.json", "hopfield_patterns.json", "corpus.txt", "provenance.jsonl", "metadata.json"} - names
    if missing:
        errors.append(f"missing required file(s): {sorted(missing)}")

    # JSON files: parse, bound depth, scan for suspicious markers (leads only).
    for jn in ("ngram_music.json", "hopfield_patterns.json", "metadata.json"):
        p = d / jn
        if jn in names and p.is_file() and not p.is_symlink():
            try:
                raw = p.read_text(encoding="utf-8")
                obj = json.loads(raw)
                if not _json_depth(obj):
                    errors.append(f"{jn}: JSON nesting deeper than {MAX_JSON_DEPTH}")
                if not isinstance(obj, dict):
                    errors.append(f"{jn}: top-level value is not an object")
                for pat in SUSPICIOUS_PATTERNS:
                    if pat in raw:
                        warnings.append(f"{jn}: contains '{pat}' (lead only)")
            except (OSError, ValueError, RecursionError) as exc:
                errors.append(f"{jn}: cannot parse ({type(exc).__name__})")

    # External pin on metadata.json (the anchor SnapshotStore does not have).
    pinned = None
    meta_path = d / "metadata.json"
    if pinned_metadata_sha256 is not None and meta_path.is_file():
        pinned = _sha256(meta_path) == pinned_metadata_sha256.lower()
        if not pinned:
            errors.append("metadata.json does not match the externally pinned hash")
    elif pinned_metadata_sha256 is None:
        warnings.append("no external pin supplied: snapshot hashes only prove internal consistency")

    # Anti-rollback by version number.
    if min_epoch is not None:
        name = d.name
        if name.startswith("v") and name[1:].isdigit():
            if int(name[1:]) < min_epoch:
                errors.append(f"snapshot {name} is older than the minimum accepted version v{min_epoch:03d}")
        else:
            errors.append(f"cannot read a version number from directory name: {name}")

    passed = not errors and (not warnings if strict else True)
    return AuditResult(passed, errors, warnings, pinned)


def audit_current(store_root, *, pinned_metadata_sha256=None, min_epoch=None, strict=False) -> AuditResult:
    """Audit the snapshot CURRENT points at, and check the pointer file itself."""
    root = Path(store_root)
    cur = root / "CURRENT"
    if not cur.is_file() or cur.is_symlink():
        return AuditResult(False, ["CURRENT is missing or a symbolic link"])
    try:
        name = cur.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return AuditResult(False, ["CURRENT cannot be read as ASCII"])
    if not (name.startswith("v") and name[1:].isdigit()) or len(name) > 12:
        return AuditResult(False, [f"CURRENT holds an invalid version name"])
    return audit_snapshot(root / name, pinned_metadata_sha256=pinned_metadata_sha256,
                          min_epoch=min_epoch, strict=strict)
