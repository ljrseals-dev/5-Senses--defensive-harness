# Limitations and what is NOT concluded

- Nothing in this repo has been run against real systems. All files are drafts.
- NTT loader: full source, hash, build flags, exact execution API, and NTT parameters are unknown. Series attribution (cocomelonc #48) is unverified.
- Detection field names are placeholders; memory-protection and unbacked-thread telemetry needs EDR/ETW access.
- 5-Senses: only part of the code was read (gate, archive, memory, providers, config, CLI, CI). The music, scouting, neural, expert and other modules were not reviewed. The zero-network claim is untested until `lab-offline` is run.
- Patch hunk line numbers are approximate; use `git apply --3way`.
- Existing 5-Senses tests that rely on auto-selected providers or auto-loaded .env will need updating.
- Rules G and B2 depend on telemetry that many setups lack (callback-target resolution, allocation-time protection).
  Without it they are UNVALIDATED. The detector tests use synthetic events only.
- Only 3 of about 48 cocomelonc posts were read. Execution methods beyond EnumDesktopsA, other callbacks, fibers,
  injection and others are not covered or tested. See docs/COVERAGE_MAP_cocomelonc.md.

## v2 additions
- Persistence rules (P1 to P4) come from two READ posts (pers-10, pers-12) and are drafts. Field names are placeholders; real Sysmon event data may differ.
- Acoustic rules (AU1, AU2) come from a talk abstract and snippets only. The full source was said to be released after the session and was not read. Audio-stream telemetry is not standard in Sysmon, so these are UNVALIDATED until you confirm a source.
- Injection rules (I1a, I1b) come from two READ posts (injection-2, injection-7). Other injection techniques (the 'advanced injection' post in the scope list was not found; injection-11 and injection-18 were seen as snippets only) are not covered.
- I1a depends on cross-process API and remote-thread telemetry (Sysmon Event 8 covers the thread; the allocation and write steps need an EDR). Without them only the remote-thread-at-LoadLibrary rule can be validated.
- 16 v2 tests pass on synthetic events. They check logic, not real detection, and never ran on real telemetry or in CI.
- Several items in the requested scope list could not be confirmed, and some post numbers conflict with search results. See docs/ROADMAP.md section 1.

## Artifact audit additions
- 5-Senses loads no model weights in the files read; the audit targets music snapshots only. The expert, language, compression, scouting and security packages and the tests were not read.
- The audit's pin is optional. Without a pin from a separate trusted source, a coordinated file-plus-metadata swap still passes. 23 audit tests pass in-process; they have not run under pytest or against the real repository.

## Test status (after the code review)
- 50 detector tests (39 in test_detector_v2.py, 11 in test_loader_chain.py) pass when run in-process in the authoring sandbox. They have not run under pytest or on GitHub CI, and they use synthetic events only.
- 23 artifact-audit tests and 16 hardening tests exist under targets/5-senses/tests/. They need a 5-Senses checkout and have not been run there.

## secure-llm target
- Everything vendored was read in full (49 files fetched, sizes matched GitHub's). Behaviour on real GPUs, TEEs, Kubernetes, Envoy, torch and a real SIEM is untested.
- The 7.1 and 5.1 fixes were tested for logic in a restricted sandbox (15 and 13 checks). File modes (0o600), TLS/socket end-to-end runs and the 5.1 self-test were not run there. The pytest files for them exist and have not been run.
- Recipe 3.1's own self-test could not run in the authoring sandbox (it uses a dunder subscript the sandbox blocks). That is a sandbox limit, not evidence the recipe fails.
- Docs vendored verbatim still contain arithmetic errors (Proposition 1.1 magnitude; Chinchilla coefficient) and an unreproduced "3-5%" overhead figure. They were not edited; see docs/CHANGES.md.
- All container images in the two manifests are pinned by tag, not digest.
- Hash-pinning of the recipes' CI actions and the harness's own CI have not been run on GitHub.
