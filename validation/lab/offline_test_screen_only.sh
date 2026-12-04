#!/usr/bin/env bash
# 5-Senses offline / zero-telemetry lab test, SCREEN-ONLY (EXPERIMENTAL, untested draft)
# Writes NO log files, NO pcap, NO result files. All state lives in a throwaway temp dir
# that is deleted on exit. Run INSIDE an isolated, snapshotted VM/container, then revert.
set -u

REPO_DIR="${1:-$HOME/5-Senses}"
PASS=0; FAIL=0; UNVAL=0
say()  { echo "[$(date -u +%H:%M:%S)] $*"; }
pass() { PASS=$((PASS+1)); say "PASS    $*"; }
fail() { FAIL=$((FAIL+1)); say "FAIL    $*"; }
unval(){ UNVAL=$((UNVAL+1)); say "UNVALID $*"; }

# Throwaway workspace in RAM-backed tmp if available; wiped on any exit.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/5senses.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT INT TERM
umask 077

[ -d "$REPO_DIR/body_of_secrets" ] || { echo "Repo not found at $REPO_DIR"; exit 2; }
cd "$REPO_DIR" || exit 2

# Phase 0: environment
say "Phase 0: environment"
for v in OPENAI_API_KEY ANTHROPIC_API_KEY OPENAI_BASE_URL BOS_PROVIDER; do
  [ -n "${!v:-}" ] && fail "env var $v is set; unset it for the offline test"
done
[ -f .env ] && fail "a .env file exists in the repo dir (load_dotenv would read it)" || pass "no .env present"

# Phase 1: static grep (leads only, printed, not saved)
say "Phase 1: static grep (leads, not proof)"
HITS="$(grep -rnE "import (requests|urllib|http\.client|socket|aiohttp)|from (requests|urllib|socket)|pickle|eval\(|exec\(|subprocess|os\.system" body_of_secrets --include=*.py 2>/dev/null || true)"
if [ -z "$HITS" ]; then pass "no obvious network/exec imports"
else say "hits:"; echo "$HITS" | head -20; unval "review the hits above manually"; fi

# Phase 2: install into a temp venv (needs network, do this BEFORE the offline phase)
say "Phase 2: install into temp venv"
python3 -m venv "$WORK/venv" && . "$WORK/venv/bin/activate"
pip install -q -e ".[dev]" >/dev/null 2>&1 && pass "install ok" || { fail "install failed"; exit 1; }

# Phase 3: commands with NO network (empty namespace)
if command -v unshare >/dev/null 2>&1; then NOSHARE=0; else NOSHARE=1; unval "unshare missing; disconnect the VM NIC instead"; fi
DB="$WORK/archive.db"
run_offline() {
  local name="$1"; shift
  local err
  if [ "$NOSHARE" -eq 0 ]; then err="$(unshare -n -- "$@" 2>&1 >/dev/null)"; else err="$("$@" 2>&1 >/dev/null)"; fi
  local rc=$?
  if [ $rc -eq 0 ]; then pass "$name (exit 0, no network)"
  else fail "$name (exit $rc)"; echo "$err" | tail -3 | sed 's/^/        /'; fi
}
say "Phase 3: offline commands"
run_offline status          body-of-secrets --db "$DB" status
run_offline import_sample   body-of-secrets --db "$DB" import data/sample_corpus/
run_offline search_hopfield body-of-secrets --db "$DB" search "Hopfield energy"
run_offline ask_classical   body-of-secrets --db "$DB" ask "What is a Hopfield network?"
run_offline neural_hopfield body-of-secrets neural hopfield
run_offline neural_mlp      body-of-secrets neural mlp
say "NOTE: import may fail if no real scanner is configured (default scanner returns 'degraded'). Treat as a finding."

# Phase 4: traffic counting with network up. Counts packets in memory; saves nothing.
say "Phase 4: outbound traffic check (needs tcpdump + root)"
if command -v tcpdump >/dev/null 2>&1; then
  IFACE="$(ip route 2>/dev/null | awk '/default/ {print $5; exit}')"; IFACE="${IFACE:-any}"
  COUNT_FIFO="$WORK/pkts"; mkfifo "$COUNT_FIFO"
  ( tcpdump -l -n -i "$IFACE" 2>/dev/null | grep -vE "ARP|mDNS|DHCP|LLDP|IGMP" | wc -l > "$WORK/count" ) &
  sleep 2
  body-of-secrets --db "$DB" status >/dev/null 2>&1
  body-of-secrets --db "$DB" search "Hopfield" >/dev/null 2>&1
  body-of-secrets --db "$DB" ask "What is a Hopfield network?" >/dev/null 2>&1
  sleep 2
  pkill -INT tcpdump 2>/dev/null; sleep 1
  PKTS="$(cat "$WORK/count" 2>/dev/null || echo "?")"
  say "non-infrastructure packets seen: $PKTS"
  [ "$PKTS" = "0" ] && pass "no outbound traffic from classical commands" \
    || { [ "$PKTS" = "?" ] && unval "could not count packets" || fail "traffic observed ($PKTS packets); rerun and inspect interactively"; }
else
  unval "tcpdump missing; zero-telemetry claim NOT validated"
fi

# Phase 5: fake key without opt-in (finding #4)
say "Phase 5: provider opt-in check (fake key, no network)"
if [ "$NOSHARE" -eq 0 ]; then
  ERR="$(OPENAI_API_KEY="sk-FAKE-for-test" unshare -n -- body-of-secrets --db "$DB" ask "What is a Hopfield network?" 2>&1 >/dev/null)"
  if echo "$ERR" | grep -qiE "openai|connection|resolve|network"; then
    fail "classical ask tried a remote provider just because a key exists"
  else pass "classical ask made no remote attempt with a key present"; fi
else unval "needs unshare; skipped"; fi

say "SUMMARY: pass=$PASS fail=$FAIL unvalidated=$UNVAL"
say "Nothing was written outside $WORK (deleted on exit). Revert the VM snapshot when done."
[ "$FAIL" -eq 0 ]
