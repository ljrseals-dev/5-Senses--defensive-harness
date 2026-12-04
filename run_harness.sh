#!/usr/bin/env bash
# Entry point for the defensive security harness (EXPERIMENTAL, untested draft).
# Usage: ./run_harness.sh <command> [DIR]     (or: bash run_harness.sh ...)
#   v2                  run all detector tests (v2 + loader-chain)   (safe, local, no network)
#   detections          alias of v2 (kept for older notes)
#   families            print the family / evidence / rule-status table
#   secure-llm          validate the vendored secure-llm target (writes nothing)
#   secure-llm-tests    run the secure-llm tests (needs pytest and cryptography)
#   apply-5senses DIR   apply patches, tests and config to a 5-Senses checkout on a new git branch
#   test-5senses  DIR   run the hardening and artifact-audit tests inside that checkout
#   lab-offline   DIR   offline / zero-telemetry test      (VM ONLY, prints to screen, writes nothing persistent)
#   lab-offline-logs DIR  same test but writes result files (OPTIONAL, VM ONLY)
# This script writes no logs and sends nothing anywhere.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
cmd="${1:-help}"
target="${2:-}"

usage() { sed -n '2,12p' "$0"; }
need_checkout() {
  [ -n "$target" ] && [ -d "$target/body_of_secrets" ] || { echo "error: pass the path of a 5-Senses checkout (needs body_of_secrets/)" >&2; exit 2; }
}
need_pytest() { python3 -c 'import pytest' 2>/dev/null || { echo "error: pytest is not installed (pip install pytest)" >&2; exit 2; }; }

case "$cmd" in
  v2|detections) need_pytest; cd "$HERE"; python3 -m pytest tests -q -p no:cacheprovider ;;
  secure-llm) cd "$HERE/targets/secure-llm" && python3 validate_target.py ;;
  secure-llm-tests) need_pytest; cd "$HERE"; python3 -m pytest targets/secure-llm/tests -q -p no:cacheprovider ;;
  families)   cd "$HERE"; python3 -m harness.registry ;;
  apply-5senses)
    need_checkout; cd "$target"
    git rev-parse --git-dir >/dev/null 2>&1 || { echo "error: $target is not a git checkout" >&2; exit 2; }
    [ -z "$(git status --porcelain)" ] || { echo "error: working tree not clean; commit or stash first" >&2; exit 2; }
    git checkout -b hardening-harness 2>/dev/null || git checkout hardening-harness
    for p in 01_hardening 02_readme 03_artifact_audit; do
      git apply --3way "$HERE/targets/5-senses/patches/$p.patch" || { echo "error: patch $p did not apply cleanly; resolve by hand, then re-run" >&2; exit 1; }
    done
    mkdir -p body_of_secrets/security tests .semgrep .github/workflows
    cp "$HERE/targets/5-senses/src/artifact_audit.py"        body_of_secrets/security/artifact_audit.py
    cp "$HERE/targets/5-senses/tests/test_artifact_audit.py" tests/test_artifact_audit.py
    cp "$HERE/targets/5-senses/tests/test_hardening.py"      tests/test_hardening.py
    cp "$HERE/targets/5-senses/config/env.example"           .env.example
    cp "$HERE/targets/5-senses/config/dependabot.yml"        .github/dependabot.yml
    cp "$HERE/ci/semgrep/5senses.yml"                        .semgrep/5senses.yml
    echo "Applied on branch hardening-harness. NOT copied: ci/github-workflows/security.yml (review it, then copy to .github/workflows/ yourself)."
    echo "Next: ./run_harness.sh test-5senses $target" ;;
  test-5senses) need_checkout; need_pytest; cd "$target"; python3 -m pytest tests/test_hardening.py tests/test_artifact_audit.py -q -p no:cacheprovider ;;
  lab-offline)       need_checkout; bash "$HERE/validation/lab/offline_test_screen_only.sh" "$target" ;;
  lab-offline-logs)  need_checkout; bash "$HERE/validation/optional-with-logs/offline_test_with_logs.sh" "$target" ;;
  help|-h|--help) usage ;;
  *) echo "error: unknown command: $cmd" >&2; usage >&2; exit 2 ;;
esac
