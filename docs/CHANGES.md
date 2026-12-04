# Code review changes (harness v2.1)

Defects found by testing before changing anything, each now covered by a regression test in `tests/test_detector_v2.py`:

| # | Defect | Effect | Fix |
|---|--------|--------|-----|
| 1 | Alert dedupe keyed on rule name only | A second, different IFEO write by the same process produced no alert | Dedupe on (rule, target) |
| 2 | Per-process state never evicted | 2,000 benign processes left 2,000 entries | TTL (900 s) and a cap (10,000), oldest first |
| 3 | `print()` inside library code | Hard to test or embed | Results returned; optional `on_result` callback |
| 4 | Three `elif` branches matched `api_call`; order silently mattered | Fragile; a hook event could fall into the callback branch | One `_classify_api` method |
| 5 | First matching branch returned for `process_create` | A WerFault child that was also unsigned lost the unsigned-binary hunt | Classification returns every signal |
| 6 | Missing `ts` fell back to wall-clock time | Mixed real and synthetic timestamps; windows broke | Reuse the last seen event time |

Structural cleanups
- Lists, windows and limits moved to `harness/config.py` (immutable tuples); the detector no longer mutates config.
- The old standalone loader detector (`detections/ntt-loader/correlation/`) duplicated v2's loader chain. Removed; its 11 tests now run against v2 as `tests/test_loader_chain.py`.
- `run_harness.sh`: checks for pytest and a clean git tree, stops on a patch that does not apply (it used to continue), rejects unknown commands.
- One CI test step; the workflow now YAML-checks `.github/` and `targets/` too and smoke-tests the registry.

Behavior change to note: `DetectorV2.run()` no longer prints. Use `on_result=print` if you want screen output.

Not changed and still open: real telemetry field names, false-positive rates, unread source posts, and the 5-Senses tree (patches never applied to a real checkout).


# v2.2: secure-llm integration

Added `targets/secure-llm/` from github.com/ljrseals-dev/secure-llm (49 files read; 23 vendored; 28 recorded with SHA-256 in PROVENANCE.json).

Two security defects found by testing the repository's own code, then fixed and re-tested:

| # | Recipe | Defect (reproduced) | Fix |
|---|--------|---------------------|-----|
| 1 | 7.1 | Manifest (including the anti-rollback epoch) was not authenticated. Editing the epoch to 99 on an old encrypted model made it pass the rollback check | Manifest fields are AES-GCM associated data; counter advances only after a successful decrypt; manifest length capped; decrypted output owner-only |
| 2 | 5.1 | A restart began the hash chain from zero on a non-empty log, so `verify()` failed on the log's own history; no size/retention limit; default file mode; a valid-cert client absent from the allow-list could grow the log | Chain resumes after restart; size-capped rotation linked by the old file's final hash; torn tail reported and next record starts a marked segment; owner-only; unknown-identity denials rate-limited |

A third problem was found while testing fix 2: a restart after a torn write glued the next record onto the unterminated fragment. Fixed (a new record always starts on its own line).

Left out on purpose: Recipe 2.1, the 18 diagrams and make_diagrams.py (theory, not security controls). Recipes 1.1 and 12.1 are vendored verbatim because 10.1 and the 11.1 smoke test import them.
The repository's own validate_repo.py and run_selftests.sh are kept under targets/secure-llm/reference/ and will fail inside this harness (they expect the full repo layout); harness-native versions are used instead.
