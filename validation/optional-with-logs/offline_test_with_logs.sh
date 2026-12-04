#!/usr/bin/env bash
# 5-Senses offline / zero-telemetry lab test (EXPERIMENTAL, needs lab tuning)
# Run INSIDE an isolated, snapshotted VM or container. Linux, root needed for tcpdump/unshare.
# Never run on a production host. Revert the snapshot afterwards.
set -u

REPO_DIR="${1:-$HOME/5-Senses}"
OUT="${2:-$PWD/5senses_offline_results}"
mkdir -p "$OUT"
PASS=0; FAIL=0; UNVAL=0
log()  { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$OUT/run.log"; }
pass() { PASS=$((PASS+1)); log "PASS    $*"; }
fail() { FAIL=$((FAIL+1)); log "FAIL    $*"; }
unval(){ UNVAL=$((UNVAL+1)); log "UNVALID $*"; }

# --- Phase 0: preconditions -------------------------------------------------
[ -d "$REPO_DIR/body_of_secrets" ] || { echo "Repo not found at $REPO_DIR"; exit 2; }
cd "$REPO_DIR" || exit 2

log "Phase 0: environment"
# Make sure no provider keys leak in from the shell or a stray .env
for v in OPENAI_API_KEY ANTHROPIC_API_KEY OPENAI_BASE_URL BOS_PROVIDER; do
  if [ -n "${!v:-}" ]; then fail "env var $v is set; unset it for the offline test"; fi
done
[ -f .env ] && fail "a .env file exists in repo dir (load_dotenv would read it)" || pass "no .env present"

# --- Phase 1: static scan for network/exec primitives ------------------------
log "Phase 1: static grep (leads only, not proof)"
grep -rnE "import (requests|urllib|http\.client|socket|aiohttp)|from (requests|urllib|socket)|pickle|eval\(|exec\(|subprocess|os\.system" \
  body_of_secrets --include=*.py > "$OUT/static_hits.txt" 2>/dev/null
HITS=$(wc -l < "$OUT/static_hits.txt")
log "static hits: $HITS (review $OUT/static_hits.txt)"
[ "$HITS" -eq 0 ] && pass "no obvious network/exec imports" || unval "review static hits manually"

# --- Phase 2: install in a venv ---------------------------------------------
log "Phase 2: install (this step uses the network, so do it BEFORE the offline phase)"
python3 -m venv "$OUT/venv" && . "$OUT/venv/bin/activate"
pip install -q -e ".[dev]" > "$OUT/install.log" 2>&1 && pass "install ok" || { fail "install failed"; exit 1; }

# --- Phase 3: run commands with NO network ----------------------------------
# unshare -n creates an empty network namespace (loopback only, down).
if ! command -v unshare >/dev/null 2>&1; then
  unval "unshare not available; run inside a VM with the NIC disconnected instead"
  NOSHARE=1
else
  NOSHARE=0
fi
run_offline() {  # name, command...
  local name="$1"; shift
  if [ "$NOSHARE" -eq 0 ]; then
    unshare -n -- "$@" > "$OUT/$name.out" 2> "$OUT/$name.err"
  else
    "$@" > "$OUT/$name.out" 2> "$OUT/$name.err"
  fi
  local rc=$?
  if [ $rc -eq 0 ]; then pass "$name exited 0 with no network"; else fail "$name exited $rc (see $name.err)"; fi
}

DB="$OUT/test_archive.db"
export HOME_BACKUP="$HOME"
log "Phase 3: offline command run"
run_offline status         body-of-secrets --db "$DB" status
run_offline import_sample  body-of-secrets --db "$DB" import data/sample_corpus/
run_offline search_hopfield body-of-secrets --db "$DB" search "Hopfield energy"
run_offline ask_classical  body-of-secrets --db "$DB" ask "What is a Hopfield network?"
run_offline neural_hopfield body-of-secrets neural hopfield
run_offline neural_mlp     body-of-secrets neural mlp

# NOTE: import is expected to FAIL if no real scanner is configured (UnavailableScanner
# returns "degraded"). Record it as a finding, not a harness error.
grep -qi "scan\|reject\|degraded" "$OUT/import_sample.err" "$OUT/import_sample.out" 2>/dev/null \
  && log "NOTE: import output mentions scan/reject; confirm whether the gate blocked the sample corpus"

# --- Phase 4: packet capture while running commands ONLINE (negative control) -
# Confirms that the commands do not try to phone home when a network IS available.
log "Phase 4: capture traffic with network available (needs tcpdump; run in VM with host-only net)"
if command -v tcpdump >/dev/null 2>&1; then
  IFACE=$(ip route 2>/dev/null | awk '/default/ {print $5; exit}')
  IFACE="${IFACE:-any}"
  tcpdump -i "$IFACE" -w "$OUT/traffic.pcap" >/dev/null 2>&1 &
  TCPID=$!
  sleep 2
  body-of-secrets --db "$DB" status >/dev/null 2>&1
  body-of-secrets --db "$DB" search "Hopfield" >/dev/null 2>&1
  body-of-secrets --db "$DB" ask "What is a Hopfield network?" >/dev/null 2>&1
  sleep 2
  kill $TCPID 2>/dev/null
  PKTS=$(tcpdump -nr "$OUT/traffic.pcap" 2>/dev/null | grep -vE "ARP|mDNS|DHCP|LLDP|IGMP" | wc -l)
  log "non-infrastructure packets seen: $PKTS (inspect $OUT/traffic.pcap)"
  [ "$PKTS" -eq 0 ] && pass "no outbound traffic from classical commands" || fail "traffic observed; inspect the pcap"
else
  unval "tcpdump not installed; zero-telemetry claim NOT validated"
fi

# --- Phase 5: provider opt-in behavior (negative test) ----------------------
log "Phase 5: key present but no opt-in (uses a FAKE key, offline namespace)"
if [ "$NOSHARE" -eq 0 ]; then
  OPENAI_API_KEY="sk-FAKE-for-test" unshare -n -- \
    body-of-secrets --db "$DB" ask "What is a Hopfield network?" \
    > "$OUT/fakekey.out" 2> "$OUT/fakekey.err"
  if grep -qiE "openai|connection|resolve|network" "$OUT/fakekey.err"; then
    fail "classical ask attempted a remote provider just because a key exists (finding #4)"
  else
    pass "classical ask did not attempt a remote call with a key present"
  fi
else
  unval "needs unshare; skipped"
fi

# --- Phase 6: filesystem writes ---------------------------------------------
log "Phase 6: unexpected file writes"
find "$REPO_DIR" -newer "$OUT/run.log" -type f \
  -not -path "*/.git/*" -not -path "$OUT/*" -not -name "*.pyc" \
  > "$OUT/new_files.txt" 2>/dev/null
log "files changed in repo during test: $(wc -l < "$OUT/new_files.txt") (review new_files.txt)"
unval "review new_files.txt manually for unexpected writes"

# --- Summary -----------------------------------------------------------------
log "SUMMARY: pass=$PASS fail=$FAIL unvalidated=$UNVAL"
echo "Results in: $OUT"
echo "Revert the VM snapshot when done."
[ "$FAIL" -eq 0 ]
