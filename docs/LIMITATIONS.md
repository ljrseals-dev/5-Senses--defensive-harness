# Limitations and what is NOT concluded

- Nothing in this repo has been run against real systems. All files are drafts.
- NTT loader: full source, hash, build flags, exact execution API, and NTT parameters are unknown. Series attribution (cocomelonc #48) is unverified.
- Detection field names are placeholders; memory-protection and unbacked-thread telemetry needs EDR/ETW access.
- 5-Senses: only part of the code was read (gate, archive, memory, providers, config, CLI, CI). The music, scouting, neural, expert and other modules were not reviewed. The zero-network claim is untested until `lab-offline` is run.
- Patch hunk line numbers are approximate; use `git apply --3way`.
- Existing 5-Senses tests that rely on auto-selected providers or auto-loaded .env will need updating.
