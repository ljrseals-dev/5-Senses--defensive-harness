# defensive-security-harness

A lab-bound, defensive-only harness: behavior-based detection rules and a windowed detector for the in-memory loader,
persistence, injection and acoustic-channel families seen in a public educational malware series, plus a hardening
bundle for the ljrseals-dev/5-Senses repository. **Everything here is an experimental, untested draft.**
No rule has been validated on real telemetry; the tests use synthetic events only.

## Quick start
```
pip install -r requirements-dev.txt
./run_harness.sh v2                          # run all detector tests (safe, local, no network)
./run_harness.sh families                    # print the family / evidence / rule-status table
./run_harness.sh secure-llm                  # validate the vendored secure-llm target (provenance hashes + manifest invariants)
./run_harness.sh secure-llm-tests            # its tests (needs pytest and cryptography)
./run_harness.sh apply-5senses ~/5-Senses    # patches onto a new git branch (needs a clean checkout)
./run_harness.sh test-5senses  ~/5-Senses
./run_harness.sh lab-offline   ~/5-Senses    # VM ONLY
```
`bash run_harness.sh <cmd>` works where the executable bit is lost. `make help` lists the same commands.

## Layout
```
run_harness.sh, Makefile            single entry point and thin wrappers
harness/
  config.py                         every list, window and limit in one place (starting sets for lab tuning)
  detector_v2.py                    windowed per-process detector: returns results, prints nothing, bounded memory
  families.py                       technique families with an evidence label (READ / ABSTRACT / LISTED) and rule status
  registry.py                       prints the family table
tests/                              synthetic-event tests (detector, loader chain, regressions for fixed defects)
rules/{persistence,injection,acoustic}/rules.yml   Sigma drafts (acoustic is from an abstract only)
detections/ntt-loader/              Sigma rules + YARA hunting leads for the in-memory loader family
targets/secure-llm/                 security recipes vendored from github.com/ljrseals-dev/secure-llm, with two security fixes (see its README)
targets/5-senses/                   hardening for github.com/ljrseals-dev/5-Senses
  patches/ 01 hardening, 02 README, 03 artifact audit
  src/artifact_audit.py, tests/     snapshot audit (Recipe 3.1 adapted) and the hardening tests
  config/                           env.example (opt-in switches, all off) and optional dependabot.yml
  docs_artifact_audit.md            what was found, the gap closed, honest limits
ci/                                 security workflow + semgrep rules, for the 5-Senses repo (not auto-copied)
validation/lab/                     offline / zero-telemetry test, screen-only, writes nothing persistent
validation/optional-with-logs/      the same test, writing result files (optional, VM only)
docs/                               PRINCIPLES, LIMITATIONS, ROADMAP, COVERAGE_MAP_cocomelonc, CHANGES
.github/                            CI for THIS repo (workflows/harness-tests.yml) and optional dependabot.yml
```

## How the parts connect
- `harness/families.py` is the source of truth for what is built, drafted or only specified; the detector and Sigma files implement it.
- `apply-5senses` applies the three patches in order, then copies the tests, env example, semgrep rules and (optional) dependabot config.
  It refuses to run on a dirty tree and stops if a patch does not apply. It does **not** copy `ci/github-workflows/security.yml`; review it first.
- `lab-offline` checks the claims the README patch makes (offline by default, opt-in providers). The lab scripts need a VM.
- Both workflows pin actions to commit SHAs (checkout v5, setup-python v6, upload-artifact v4) looked up on 2026-12-04. Re-verify before relying on them.

## Safety and logging
Defensive use in an isolated, authorized lab only. The harness holds state in memory, writes no logs and sends nothing anywhere.
The default lab script prints to the screen and writes nothing persistent. The with-logs variant is optional and clearly separate.
See `docs/PRINCIPLES.md` and `docs/LIMITATIONS.md`.

License: MIT.
