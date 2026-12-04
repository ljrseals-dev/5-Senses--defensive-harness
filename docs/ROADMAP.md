# Harness v2: design and roadmap (EXPERIMENTAL)

Defensive only, lab-bound. Every rule is experimental and unvalidated on real telemetry.
Evidence labels: READ (page text read), ABSTRACT (abstract or snippet only), LISTED (named by the user, not found).
Minimal logging by design: the harness holds state in memory and prints to the screen. Nothing is written or sent anywhere.

## 1. Executive summary
Threat model = year-over-year evolution of cocomelonc's educational series. What was actually read:
- In-memory loaders (#1 RC5, #44 DFT, #47 Trivium): READ. Chain = transform, recover in memory, make executable, run via an `EnumDesktopsA` callback.
- IFEO persistence (pers-10) and Accessibility Features (pers-12): READ. Registry-based; no memory chain.
- Acoustic covert channel (hack.lu 2026): ABSTRACT. Payload is FSK-encoded, demodulated with Goertzel, DFT-keyed, delivered speaker to microphone, then executed.
- Injection (injection-2 classic DLL injection, injection-7 SetWindowsHookEx): READ. injection-2 = open target, RWX alloc in it, write DLL path, remote thread at LoadLibraryA. injection-7 = global WH_KEYBOARD hook loads the DLL into other processes; the post says it failed on Windows 10 and attributes that to Code Integrity Guard.
- AI items (#46 neural distinguisher, physics-guided demodulator): ABSTRACT. No runtime rule justified.
- #48 NTT: the post itself was not found. Mapped to the loader family by inference.
- Not found or conflicting with search: several numbers in the user's list (for example #32 is FEAL-8 in search, not Lucifer).

## 2. Architecture
| Component | Status |
|---|---|
| harness/families.py: evidence-labelled family registry | Built |
| harness/detector_v2.py: windowed per-process correlation, alert vs hunt tiers | Built (synthetic tests) |
| rules/persistence, rules/acoustic: Sigma, experimental | Draft |
| detections/ntt-loader: Sigma rules and YARA hunting leads (the correlation logic now lives in harness/detector_v2.py) | Built |
| Orchestrator, collectors, normalizer, validation, reporter | Spec only (lab scripts exist for the offline test) |

## 3. Safe execution and isolation
Hash-pinned benign samples only. Snapshot before and after, verified revert. Host-only network. Audio isolation: virtual audio device to a null sink, no host microphone passthrough, no speaker output. Persistence cases run in a discarded snapshot with a registry diff before and after. Anything not on the allowlist gets static analysis, never execution. Nothing was downloaded, compiled or run while building this.

## 4. Telemetry
| Signal | Source | Rule |
|---|---|---|
| Registry set | Sysmon 12/13 | P1 to P3 |
| Process create (parent, signed) | Sysmon 1 | A, P4 |
| Allocation / protection change | ETW Threat-Intelligence or EDR | B, B2 |
| Thread start module | Sysmon 8 or EDR | C |
| Callback API target | EDR with argument resolution | G |
| Audio stream open (direction, process) | Windows audio ETW or EDR | AU1, AU2 |
Gaps: G, B2 and audio telemetry are often unavailable. Those rules stay UNVALIDATED until confirmed.

## 5. Rules and correlation
| Family | Rule | Tier | Evidence | Status |
|---|---|---|---|---|
| Loader | D = (B or B2) and (C or G), 60 s | alert | READ | Built |
| Persistence | P1 IFEO Debugger, P2 SilentProcessExit/GlobalFlag, P3 accessibility target | alert (rare legitimate writers) | READ | Built + Sigma draft |
| Persistence | P4 WerFault child in user path | hunt | READ | Built |
| Generic | A unsigned binary in user path | hunt | n/a | Built |
| Acoustic | AU1 capture by non-media process | hunt | ABSTRACT | Built |
| Acoustic | AU2 capture + loader chain, same process, 300 s | alert | ABSTRACT | Built |
| Injection | I1a remote thread at LoadLibrary (alone) and the full chain RWX alloc + write + thread, 60 s | alert | READ | Built |
| Injection | I1b global hook by unsigned binary (hunt); hook + unsigned module in a foreign process (alert) | hunt / alert | READ | Built |
| Math/entropy | no algorithm signature; entropy rules hunting only | hunt | READ #44 | SPEC |
| AI | none | n/a | ABSTRACT | N/A |
The talk abstract claims DFT keying defeats entropy and signature scanning, so entropy and YARA stay hunting leads and behavior carries the alerting.

## 6. Mitigations
Application control (WDAC/AppLocker, audit then enforce); Code Integrity Guard / signed-module enforcement on sensitive processes (the injection-7 post reports it blocks the hook technique); memory protection (ACG, CFG, ASR) with a reviewed JIT allowlist; EDR memory scanning; restrict writes under Image File Execution Options and SilentProcessExit; audio capture permissions per app; disable unused audio devices on servers. The harness can confirm a control blocks or alerts on lab samples. It cannot prove coverage of unknown real-world techniques.

## 7. Lab validation
| Case | Family | Evidence | Success |
|---|---|---|---|
| T1 benign baseline apps | FP check | n/a | FP rate recorded |
| T2 RWX alloc + callback | Loader | READ | D fires |
| T3 RW then RX + callback | Loader | READ | D fires |
| T4 thread-based variant | Loader | inference | D fires |
| T5 changed transform/parameters | Variant | inference | behavior still fires |
| T6 enforce-mode allowlisting | Prevention | n/a | block event |
| T7 IFEO Debugger and sethc | Persistence | READ | P1/P3 fire; registry diff clean after revert |
| T8 SilentProcessExit | Persistence | READ | P2 fires |
| T9a classic DLL injection | Injection | READ | I1a fires | 
| T9b SetWindowsHookEx injection | Injection | READ | I1b hunt, then alert on foreign unsigned load; blocked where CIG is enforced |
| T10 audio capture alone | Acoustic | ABSTRACT | AU1 hunt only |
| T11 audio + loader chain | Acoustic | ABSTRACT | AU2 fires; needs the full source, released after the talk |
| T12 rollback | Safety | n/a | hash match |
False-positive handling: run T1 over several days, add reviewed exclusions, re-run T2 to T11 after each change.

## 8. Variant generalization
Different cipher or NTT parameters leave the behavior chain unaffected. A new execution API means one config entry in `callback_apis` plus a test. New posts follow: read, classify allocation and execution method, add a test, write a rule only where a method evades the chain. The persistence family should be extended to the other persistence posts (run keys, extension hijacking, symlinks, LNK, Windows Setup) only after reading each one.

## 9. Risk
Artifact risk Low (benign message boxes read so far). Technique risk Moderate for loaders, Moderate-High for persistence with a real payload, unassessed for acoustic. Residual: other APIs, fibers, module stomping, injection, unread posts.

## 10. Evidence vs inference
Read: #1, #44, #47, pers-10, pers-12. Read also: injection-2, injection-7. Abstract only: acoustic talk, AI items, about 10 more search snippets. Unknown: execution methods of about 40 unread posts, #48 source, real telemetry field names, false-positive rates. All tests use synthetic events.

## 11. Next steps
1. Read the remaining injection posts (injection-11, -18, -20 and others; only snippets seen) and extend I1.
2. Read the acoustic source when it is released; replace AU1/AU2 assumptions with the real receive and execute chain.
3. Map telemetry to your stack and convert rules to native queries (KQL, SPL, EQL).
4. Run lab cases T1 to T8 in an isolated VM.


## Addendum: secure-llm target
The harness now also covers hardening an LLM serving deployment (artifact audit, weight encryption with anti-rollback, MAC-chained runtime integrity,
minimal telemetry, read-only diagnostics). That is a different scope from detecting malware loaders, and the registry labels it separately
(`secure_llm_serving`). Next steps: run the pytest files and `selftests.sh` on a real machine; pin the manifest images by digest; add TLS to syslog
and authentication to /metrics; correct the vendored docs' arithmetic with the repository owner's approval.
