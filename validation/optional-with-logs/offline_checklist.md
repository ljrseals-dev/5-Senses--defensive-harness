# 5-Senses Offline / Zero-Telemetry Lab Checklist (experimental)

**Scope:** verify the README claims "fully offline by default" and "zero telemetry".
**Status:** nothing here has been run. Every item starts as UNVALIDATED.

## Setup (isolated lab only)
- [ ] Fresh Linux VM or container, snapshot taken, no production network access
- [ ] Python 3.10+ installed
- [ ] Repo cloned to `~/5-Senses`
- [ ] No `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_BASE_URL`, or `BOS_PROVIDER` set
- [ ] No `.env` in the repo directory (config.py calls `load_dotenv()` at import)
- [ ] `tcpdump` installed on the VM

## Test matrix
| # | Test | Expected | Result |
|---|------|----------|--------|
| 1 | Static grep for network/exec imports | None, or each hit explained | |
| 2 | `body-of-secrets status` in an empty network namespace | Exit 0 | |
| 3 | `import data/sample_corpus/` offline | Imports, OR rejected by the gate (see finding #1) | |
| 4 | `search "Hopfield energy"` offline | Exit 0 | |
| 5 | `ask "What is a Hopfield network?"` offline | Classical answer, no network error | |
| 6 | `neural hopfield` and `neural mlp` offline | Exit 0 | |
| 7 | Same commands with network up + packet capture | Zero non-infrastructure packets | |
| 8 | Fake API key set, no `BOS_PROVIDER` | **Should not** call a remote provider (finding #4) | |
| 9 | Review files written during the run | Only the DB and expected outputs | |
| 10 | Snapshot revert, then compare to baseline | Identical | |

## Decision rules
- **Pass:** exit 0 offline, zero outbound packets, no remote call with a key present.
- **Fail:** any outbound connection from a classical command, or a remote-provider attempt without explicit opt-in.
- **Unvalidated:** tool missing (`unshare`, `tcpdump`), or a step skipped.

## Known limits of this test
- Does not cover `music`, `scouting`, or other modules I haven't read.
- Packet capture inside a VM won't catch traffic over unusual paths (for example, to a host-only gateway) unless you capture on the host too.
- DNS lookups to the VM's resolver may appear as infrastructure noise. Filter carefully, and don't hide real traffic.
- A static grep proves nothing about runtime behavior. It only produces leads.

## Expected findings to confirm
1. Whether the sample corpus import is blocked by the default `UnavailableScanner`.
2. Whether a stray API key silently enables a remote provider.
3. Whether `rglob` import follows symlinks outside the folder (add a symlink test if you want to confirm).

## Cleanup
- [ ] Copy `5senses_offline_results/` off the VM
- [ ] Revert the snapshot
