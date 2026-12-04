#!/usr/bin/env bash
# Entry point for the defensive security harness (EXPERIMENTAL, untested draft).
# Usage:
#   ./run_harness.sh detections            run the correlation unit tests (safe, local, no network)
#   ./run_harness.sh v2                    run the v2 detector tests (safe, local)
#   ./run_harness.sh families              print the family/evidence/rule-status table
#   ./run_harness.sh apply-5senses DIR     apply patches + tests + docs to a 5-Senses checkout (git branch)
#   ./run_harness.sh test-5senses  DIR     run the hardening tests inside that checkout
#   ./run_harness.sh lab-offline   DIR     offline/zero-telemetry test (VM ONLY, writes nothing persistent)
#   ./run_harness.sh lab-offline-logs DIR  optional version that writes result files (VM ONLY)
# Writes no logs of its own. Nothing here sends data anywhere.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
cmd="${1:-help}"; target="${2:-}"

need_dir() { [ -d "$target/body_of_secrets" ] || { echo "Pass the path of a 5-Senses checkout"; exit 2; }; }

case "$cmd" in
  detections)
    python3 -m pytest "$HERE/detections/ntt-loader/correlation" -q ;;
  v2)
    cd "$HERE" && python3 -m pytest tests -q ;;
  families)
    cd "$HERE" && python3 -m harness.registry ;;
  apply-5senses)
    need_dir; cd "$target"
    git checkout -b hardening-harness 2>/dev/null || git checkout hardening-harness
    git apply --3way "$HERE/targets/5-senses/patches/01_hardening.patch"
    git apply --3way "$HERE/targets/5-senses/patches/02_readme.patch"
    cp "$HERE/targets/5-senses/tests/test_hardening.py" tests/test_hardening.py
    cp "$HERE/targets/5-senses/config/env.example" .env.example
    mkdir -p .semgrep .github/workflows
    cp "$HERE/ci/semgrep/5senses.yml" .semgrep/5senses.yml
    cp "$HERE/targets/5-senses/config/dependabot.yml" .github/dependabot.yml
    echo "Applied. NOT copied: ci/github-workflows/security.yml (review it, then copy to .github/workflows/ by hand)."
    echo "Next: ./run_harness.sh test-5senses $target" ;;
  test-5senses)
    need_dir; cd "$target"; python3 -m pytest tests/test_hardening.py -q ;;
  lab-offline)
    need_dir; bash "$HERE/validation/lab/offline_test_screen_only.sh" "$target" ;;
  lab-offline-logs)
    need_dir; bash "$HERE/validation/optional-with-logs/offline_test_with_logs.sh" "$target" ;;
  *) sed -n '2,12p' "$0" ;;
esac
