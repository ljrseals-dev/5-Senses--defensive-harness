# targets/secure-llm

Security-relevant code and docs vendored from github.com/ljrseals-dev/secure-llm (fetched 2026-12-04), with two security fixes
and the telemetry upgrade applied. **Experimental. See "What was and was not run" below.**

## What is here, and why these files
The harness is a defensive toolkit, so this target holds the repository's security recipes, manifests and design notes. It does not
contain the book's theory material: Recipe 2.1 (scaling law), the 18 ASCII diagrams and `make_diagrams.py` were left out on purpose; they are not
security controls. Recipes 1.1 and 12.1 ARE vendored (verbatim) because other recipes import them: 10.1's torch layer needs 1.1 and the 11.1 smoke test needs 12.1.

| Path | Origin | Status |
|---|---|---|
| code/recipe_3_1_artifact_auditor.py | repo | verbatim |
| code/recipe_10_1_integrity_checked_deltanet.py, recipe_11_1_sidecar.py, recipe_11_1_smoke_test.py | repo | verbatim |
| code/recipe_8_1_*.yaml, recipe_11_1_*.yaml | repo | verbatim |
| code/recipe_4_1, 6_1, 9_1 + telemetry_presets.py | repo + telemetry upgrade | modified (minimal-logging options, all off by default) |
| code/recipe_5_1_secure_diagnostic_agent.py | repo + fix | **modified** (audit log) |
| code/recipe_7_1_safetensors_encryption.py | repo + fix | **modified** (anti-rollback) |
| assets/ (schema, Dockerfile, compose) | repo | verbatim |
| docs/ (Parts II-IV, open problems, execution notes, coding log) | repo | verbatim, reference only |
| reference/ | repo's own validate_repo.py and run_selftests.sh | verbatim; expect the full repo layout, will fail here |
| validate_target.py, selftests.sh, tests/ | this harness | new |

`PROVENANCE.json` records an origin, a status and a SHA-256 for every file. `python validate_target.py` re-checks them.

## The two security fixes (both reproduced before being changed)
1. **Recipe 7.1 anti-rollback bypass.** The manifest, including the epoch, was not authenticated by AES-GCM. Editing the epoch field to a
   large number made an old encrypted model pass the rollback check. Fix: the manifest fields are authenticated as GCM associated data;
   the monotonic counter advances only after a successful decrypt; manifest length is capped; decrypted output is created owner-only.
2. **Recipe 5.1 audit log.** A restart restarted the hash chain from zero on a non-empty file, so `verify()` failed on the log's own
   history. It also had no size or retention limit, default file permissions, and let a valid-certificate client absent from the allow-list
   grow the log. Fix: the chain resumes after restart, rotation is size-capped and linked by the previous file's final hash, a torn last line
   is reported and the next record starts a marked segment, the file is owner-only, and unknown-identity denials are rate-limited.

## What was and was not run
Ran in a restricted authoring sandbox: the logic of both fixes (15 checks for 7.1, 13 for 5.1), the telemetry upgrades, the 10.1 and 6.1
self-tests, `validate_target.py`, and a byte-for-byte comparison of every "verbatim" file with what GitHub served.
NOT run there: file modes (`0o600`; `os.open` is blocked), TLS and socket tests (the 5.1 and 4.1 end-to-end self-tests), Recipe 3.1's
self-test (a sandbox restriction on its code, not a failure), and anything needing torch, a GPU, Kubernetes, Envoy or a real SIEM.
The pytest files in tests/ cover these but have not been run under pytest. Run `bash selftests.sh` and `python -m pytest targets/secure-llm/tests -q` on a real machine.

## Findings left open
- All 7 container images in the two manifests are pinned by tag, not digest (`validate_target.py` prints a note; the repo's validator does not check this).
- The repo's own docs still carry the arithmetic errors listed in `docs/` of the harness (Proposition 1.1 says 5.5e14 where the stated parameters give 5.5e11;
  the Chinchilla coefficient 0.002 is inconsistent with C = 6ND and D = 20N). Those files are vendored verbatim and were not edited.
- The repo says integrity overhead is "3-5%" in Part IV and execution-notes; its own coding log says that figure was not reproduced. Treat it as unmeasured.
- Syslog has no TLS and `/metrics` has no authentication (both default to loopback).
