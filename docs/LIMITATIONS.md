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
- Injection (I1) is SPEC only. The injection posts were not read.
- 16 v2 tests pass on synthetic events. They check logic, not real detection, and never ran on real telemetry or in CI.
- Several items in the requested scope list could not be confirmed, and some post numbers conflict with search results. See docs/ROADMAP.md section 1.
