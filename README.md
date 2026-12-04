# defensive-security-harness

A lab-bound, defensive-only harness with two parts, wired behind one entry point (`run_harness.sh`).
**Everything here is an experimental, untested draft.**

## Layout
```
run_harness.sh                      single entry point (and Makefile wrappers)
harness/                            v2: evidence-labelled family registry + windowed detector (in memory only)
rules/persistence, rules/injection, rules/acoustic   v2 Sigma drafts (persistence and injection from READ posts; acoustic from an abstract)
tests/                              v2 detector tests (synthetic events)
detections/ntt-loader/              benign "transform, recover, execute" loader family
  sigma/rules.yml                   behavioral rules (A hunting lead; B, B2, C, G medium)
  yara/loader_traits.yar            hunting leads (do not auto-block)
  correlation/detector.py + tests   per-process scoring in a 60 s window; alert = (B or B2) and (C or G); in memory only
targets/5-senses/                   hardening for github.com/ljrseals-dev/5-Senses
  patches/                          symlink + 10 MiB limits, explicit remote-provider opt-in, README
  tests/test_hardening.py           16 tests for the patched behavior
  config/env.example                new opt-in switches, all off by default
  config/dependabot.yml             optional: monthly PRs for pip + Actions bumps (copied by apply-5senses; delete to disable)
ci/                                 security workflow (bandit, semgrep, pip-audit) + custom semgrep rules
validation/lab/                     offline / zero-telemetry test, SCREEN-ONLY, writes nothing persistent
validation/optional-with-logs/      same test but writes result files (optional, VM only)
docs/                               principles, limitations, cocomelonc coverage map (partial)
.github/workflows/harness-tests.yml  CI for THIS repo: detector tests, YAML and shell syntax checks
.github/dependabot.yml              monthly PRs to bump pinned action SHAs (optional; delete to disable)
```

## Quick start
```
./run_harness.sh detections                 # safe: unit-tests the loader correlation logic
./run_harness.sh v2                         # safe: runs the v2 detector tests
./run_harness.sh families                   # prints the family/evidence/rule-status table
./run_harness.sh apply-5senses ~/5-Senses   # patches onto a new git branch
./run_harness.sh test-5senses  ~/5-Senses
./run_harness.sh lab-offline   ~/5-Senses   # VM ONLY
```

## Wiring (how the parts connect)
- `apply-5senses` applies the patches, tests, env example, and semgrep rules to the target checkout.
- The CI workflow (`ci/github-workflows/security.yml`) reads `.semgrep/5senses.yml` placed there by `apply-5senses`.
  It is NOT auto-copied, so you can review it before enabling it.
- `.github/workflows/harness-tests.yml` tests this repo itself. It is separate from `ci/github-workflows/security.yml`, which is meant for the 5-Senses repo.
  Both workflows are pinned to commit SHAs for actions/checkout (v4), actions/setup-python (v5) and actions/upload-artifact (v4), looked up on 2026-12-04. Re-check them before relying on them and update when you upgrade.
- `lab-offline` checks the claims the README patch makes (offline by default, opt-in providers).
- The NTT detections are independent of 5-Senses; they share only the principles and the validation approach.

## Safety
Defensive use in an isolated, authorized lab only. See `docs/PRINCIPLES.md` and `docs/LIMITATIONS.md`.
Minimal logging by design: nothing here sends data anywhere.

License: MIT.
