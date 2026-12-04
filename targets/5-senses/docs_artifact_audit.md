# 5-Senses artifact audit (adapted from manuscript Recipe 3.1)  EXPERIMENTAL

## What I found before writing it (read as text; nothing was run)
- 5-Senses does not load weights: no pickle, torch.load, safetensors or GGUF in the files read. Its "models" are
  classical, built in-process, so a full Recipe 3.1 port (safetensors header parsing, GGUF scanning) would guard nothing.
- The one place state is saved and reloaded is `music/snapshots.py` (SnapshotStore), JSON only, with atomic writes,
  per-file SHA-256, a metadata manifest, a corpus-hash sidecar, and rollback. That is already a good design.
- I read music/{cli,corpus,encoder,snapshots,ngram,hopfield}.py and neural/{hopfield,mlp}.py. Not read: expert, language,
  compression, security packages, scouting, and the tests.

## The gap this closes
SnapshotStore.verify() proves the snapshot's files agree with its own metadata.json. An attacker who can write the
snapshot directory can change a file AND rewrite metadata.json to match, and verify() still passes. The audit adds:
1. an external pin on metadata.json (a hash you keep somewhere the snapshot writer cannot touch);
2. an anti-rollback floor (minimum accepted version number);
3. symlink, subdirectory, extension, size-cap and JSON-depth checks that verify() does not do;
4. the Recipe 3.1 forbidden-extension list (pickle and executable formats), kept as a hard reject.

## Files
- src/artifact_audit.py: standard library only, in memory, no logging, no writes.
- patches/03_artifact_audit.patch: calls the audit from SnapshotStore.load(); pin and floor are optional constructor arguments.
- tests/test_artifact_audit.py: 23 cases; they pass in-process here, not yet under pytest or on the real repo.

## Honest limits
- Optional by default: with no pin supplied the audit only warns (non-strict) and the coordinated-swap case still passes.
  The pin has to come from you; the audit cannot create trust by itself.
- It does not defend against a malicious snapshot that is internally valid and pinned (for example, a poisoned corpus).
  The suspicious-pattern scan is a lead only, since corpus text can contain those strings innocently.
- The patch hunks were written against my copy of snapshots.py and may need `git apply --3way`.
- Existing tests that construct SnapshotStore(root) still work (new arguments are keyword-only and optional), but a test
  that writes extra files into a snapshot directory will now be rejected. Not checked against the repo's test suite.
- The size caps (64/16/64/64 MiB) are placeholders.
