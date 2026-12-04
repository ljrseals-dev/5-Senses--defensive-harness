# Coverage map: cocomelonc "Malware and cryptography" series (PARTIAL, defensive)

Status: EXPERIMENTAL / INCOMPLETE. Read-only research (search + public pages). Nothing was downloaded,
compiled or run. The site's index and tag pages returned no post list, so this is built only from
search results. Gaps are marked UNVERIFIED rather than guessed.

## Why per-payload patches are not the approach
Series posts share one loader pattern: transform or encrypt bytes, recover them in memory, make memory
executable, run it. Swapping the algorithm changes nothing for behavior rules B, C and D. Algorithm
signatures are rejected in the harness for that reason. Coverage is judged by execution mechanics.

## Posts confirmed from search results (dates as listed in results)
| # | Topic | Date | Type (per snippet) | Harness rules expected to apply |
|---|-------|------|--------------------|---------------------------------|
| 1 | RC5 | 2023-08-13 | payload encrypt/decrypt | B, C, D (A, E hunting) |
| 20 | Skipjack | 2023-08-28 | payload encrypt/decrypt | B, C, D |
| 26 | SAFER | 2024-04-09 | payload encrypt/decrypt | B, C, D |
| 30 | Khufu | 2024-07-21 | payload encryption | B, C, D |
| 32 | FEAL-8 | 2024-09-12 | payload encryption | B, C, D |
| 34 | DFC | 2024-11-10 | payload encryption | B, C, D |
| 35 | Treyfer | 2024-11-30 | payload encryption | B, C, D |
| 38 | Camellia (S-box analysis) | 2024-12-29 | payload encryption | B, C, D |
| 43 | Mars | 2025-07-16 | payload encrypt/decrypt | B, C, D |
| 44 | Discrete Fourier Transform | 2026-03-05 | payload encrypt/decrypt | B, C, D |
| 45 | Shamir Secret Sharing | 2026-07-02 | key/secret splitting (not a transform loader, per snippet) | UNVERIFIED |
| 46 | Neural distinguisher for Speck | 2026-10-27 | cryptanalysis (C + PyTorch), not a loader | N/A (no execution chain stated) |
| 47 | Trivium stream cipher | 2026-11-26 | payload encrypt/decrypt, x64 "Meow-meow!" MessageBox shellcode | B, C, D |
| 48 | NTT (from your screenshot) | 2026-12-01 per folder name | transform/recover/execute | B, C, D (post itself not found in search) |

"Expected to apply" is an inference from titles and snippets, not from reading source code.

## What is NOT known
- Posts 2-19, 21-25, 27-29, 31, 33, 36-37, 39-42: not seen in this session. Titles and techniques UNVERIFIED.
- Whether every post executes the recovered bytes in-process, or uses a different execution method
  (callbacks, fibers, injection into another process). Any that do may evade rules B and C.
- Whether posts 45 and 46 contain a loader at all.
- The payload each post uses. Post 47 states the usual x64 Meow-meow! MessageBox payload; others UNVERIFIED.

## Coverage conclusions (conservative)
- Rules B, C, D should cover any in-process transform-recover-execute loader regardless of cipher. NOT validated.
- Static rules (A hunting, E/F YARA) will only catch samples using the demo stub or strings.
- Gap candidates to check when reading individual posts: non-VirtualAlloc allocation, execution via
  callbacks/fibers, injection into other processes, and already-executable memory regions.

## Next steps (read-only, defensive)
1. Fetch individual post pages (URLs follow /malware/YYYY/MM/DD/malware-cryptography-N.html) and classify
   the execution method per post. Do not download or compile any code.
2. Add one benign test case per distinct execution method to validation/, using lab-built benign samples only.
3. Write a behavior rule only where a method is confirmed to evade B/C/D.


---
# UPDATE: execution methods classified from reading 3 posts (text only; nothing downloaded, compiled or run)

| Post | Transform | Allocation / protection | Execution method | Notes |
|------|-----------|-------------------------|------------------|-------|
| #1 RC5 (2023) | RC5 | VirtualAlloc, PAGE_EXECUTE_READWRITE (RWX) | callback: EnumDesktopsA | RWX from the start. No separate protection change. |
| #44 DFT (2026) | Discrete Fourier Transform | VirtualAlloc, PAGE_EXECUTE_READWRITE (RWX) | callback: EnumDesktopsA | Post says the point is to avoid crypto constants; also notes padding with NOP bytes. |
| #47 Trivium (2026) | Trivium stream cipher | VirtualAlloc RW, then VirtualProtect to PAGE_EXECUTE_READ | callback: EnumDesktopsA | Cleaner RW to RX pattern. Linux demo only checks round-trip and does not execute. |
| #48 NTT | (post not read) | UNVERIFIED | UNVERIFIED | |

## What this changes (defensive findings)

1. **Execution method is a callback, not a thread.** All three posts run the recovered bytes by passing the
   buffer to EnumDesktopsA as a callback. No CreateThread, so **Rule C (thread start in unbacked memory) will not fire.**
   This is a real gap in rule C and in the correlation rule D (which needs B + C).
2. **Two allocation patterns, only one fits Rule B.** Trivium uses RW then VirtualProtect to RX, which is a protection
   *change*. RC5 and DFT allocate RWX in one call, so there is no change event. Rule B as written ("private memory made
   executable", keyed on a protection change) can miss the RWX-at-allocation case unless allocation events are also watched.
3. **YARA string rules need correction.** The demo stub bytes `fc 48 81 e4 f0 ff ff ff e8` do appear in all three, so
   the stub clause still matches the plaintext payload. But the NTT/DFT/Trivium programs keep the payload in the clear in
   their source before transforming it (posts #44 and #47 both hold the plaintext array), so a compiled sample that embeds
   plaintext is catchable statically. A real malicious variant would not.
4. **Detectable via API sequence, which the harness did not model.** Common to all three: VirtualAlloc, copy, then a call into
   the buffer through a *Windows callback API* (EnumDesktopsA here). A behavior rule on "callback API invoked with a
   function pointer into private/unbacked memory" is the missing piece.
5. **Post #1 itself notes it is detectable:** fixed crypto constants (RC5 magic numbers) can be found with a hexdump search,
   and the author reports 21 of 71 engines flagged it. Post #44 argues the DFT approach avoids those constants, which supports
   rejecting algorithm-constant signatures as a primary defense.

## Defensive additions (IMPLEMENTED as experimental drafts; rules not validated on real telemetry)
- **Rule G (new, medium confidence): callback-API execution into private memory.** Detect calls such as EnumDesktopsA
  (and similar callback-taking APIs) where the callback address lies in a private, non-image-backed region.
  Needs EDR/ETW telemetry that resolves the callback target; otherwise UNVALIDATED.
- **Rule B2 (extend B): allocation with execute permission.** Flag private allocations created already as
  EXECUTE_READWRITE in non-JIT processes, not only protection changes.
- **Update correlation (D):** treat B (or B2) plus either C or G as the alert condition, not B + C only.
- **Add test cases T3a/T3b:** a benign lab sample using the RWX pattern and one using the callback pattern.

## Still unknown
- Posts not read (about 45 of them) may use other APIs, injection, or fibers. Only 3 of ~48 are classified.
- Post #48's allocation and execution method. Its source was not found.
- Whether EnumDesktopsA is the series' default. It appears in all three posts read; treat as a strong hint, not proof.

## Implementation status (after the update)
- Sigma rules dsh-ntt-0004 (B2, RWX at allocation) and dsh-ntt-0005 (G, callback API into unbacked memory) added.
- Correlation now alerts on (B or B2) AND (C or G) within 60 s and score >= 70. Single signals never alert.
- 7 new detector tests; 11 of 11 pass in-process. They test the logic on synthetic events only.
- NOT validated: real EDR/ETW field names, whether any product exposes callback-target resolution (Rule G),
  false-positive rate for legitimate callback APIs, and behavior on the 45 unread posts.
- Rule G's API list (EnumDesktops*, EnumWindows, EnumChildWindows, EnumSystemLocalesA, EnumTimeFormatsA) is a starting set
  inferred from one API seen in 3 posts plus common callback-taking APIs. It is not exhaustive.

## v2 update (read: pers-10, pers-12; abstract: hack.lu 2026 acoustic talk)
- pers-10 (IFEO): sets GlobalFlag 512 under IFEO plus ReportingMode and MonitorProcess under SilentProcessExit, so a program runs when the target exits (parent WerFault.exe per the post); a second variant sets an IFEO Debugger value. Rules P1, P2, P4.
- pers-12 (Accessibility Features): IFEO Debugger on sethc.exe (and the post lists utilman, osk, Magnify, Narrator, DisplaySwitch). Rule P3. The post names APT3, APT29 and APT41 as users of sticky-keys persistence.
- Acoustic talk abstract: FSK transport, Goertzel demodulation, DFT-keyed payload, speaker to microphone, then execution; says entropy and signature scanning are defeated. Rules AU1, AU2 (hunting and correlation only).

## Injection update (read: injection-2, injection-7)
- injection-2 (classic DLL injection): OpenProcess with full access, VirtualAllocEx RWX, WriteProcessMemory of the DLL path, CreateRemoteThread with LoadLibraryA as the start address. Rules I1a. Note: this is the first read post with a remote RWX allocation, so the earlier B2 (RWX at allocation) concept applies cross-process too.
- injection-7 (SetWindowsHookEx): installs a global WH_KEYBOARD hook (thread ID 0) so a DLL loads into other processes. No remote write or remote thread, so the I1a chain will not see it; I1b covers it. The post reports it failed on Windows 10 and attributes this to Code Integrity Guard, which is a mitigation to validate in the lab.
- The post reports 5 of 67 AV engines flagged injection-7's sample, which supports not relying on AV alone.
