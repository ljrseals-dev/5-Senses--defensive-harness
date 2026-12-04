#!/usr/bin/env bash
# Runs the vendored secure-llm recipes' own self-tests plus the validator. EXPERIMENTAL. Writes nothing persistent.
# Skips Recipe 2.1 (not vendored) and torch-dependent code unless torch is installed. Run from anywhere.
set -euo pipefail
cd "$(dirname "$0")/code"
for f in recipe_3_1_artifact_auditor recipe_4_1_telemetry_collector recipe_5_1_secure_diagnostic_agent \
         recipe_6_1_token_telemetry_schema recipe_7_1_safetensors_encryption recipe_9_1_vllm_security_metrics \
         recipe_10_1_integrity_checked_deltanet; do
  echo "== $f"; python3 "$f.py" > /dev/null && echo pass
done
echo "== recipe_11_1_sidecar";    python3 recipe_11_1_sidecar.py --selftest > /dev/null && echo pass
echo "== recipe_11_1_smoke_test"; python3 recipe_11_1_smoke_test.py --dev > /dev/null && echo pass
cd ..; python3 validate_target.py
