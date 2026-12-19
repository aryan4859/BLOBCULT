# Behavioral telemetry and detection for the `-t` loader

> **Lab use only.** Run everything here in an isolated VM you own, with a
> snapshot first. Use benign payloads you generated (the capture script uses a
> 1-byte `ret` stub). Never upload samples to VirusTotal.

This directory is the blue-team counterpart to BLØBCULT's scantime lesson:
XOR changes the bytes on disk, but the `-t` loader still performs the same
memory-allocation -> protection-flip -> thread-start sequence in memory.
See [`../docs/02-loader-and-wx.md`](../docs/02-loader-and-wx.md) for the
step-by-step lab.

## What the `-t` loader emits (Windows)

Source: `TestPayload()` in [`../main.c`](../main.c).

| Stage | Loader action (`main.c`) | Observable event | Key fields / values | Who can see it |
|-------|--------------------------|------------------|---------------------|----------------|
| 1. Decrypt | `DecryptKey` + `Xor` in heap buffers | No dedicated ETW event | — | — |
| 2. Allocate | `VirtualAlloc(NULL, PayloadSize, MEM_COMMIT \| MEM_RESERVE, PAGE_READWRITE)` | `Microsoft-Windows-Threat-Intelligence` (ETW-TI), Event ID **6** (`Local Virtual Memory Allocation` / `ALLOCVM`) | `CallingProcessId == TargetProcessId == OriginalProcessId` (loader PID), `BaseAddress`, `RegionSize`, `AllocationType = 0x3000` (`MEM_COMMIT \| MEM_RESERVE`), `ProtectionMask = 0x04` (`PAGE_READWRITE`) | PPL anti-malware / EDR consumer only |
| 3. Copy | `memcpy(pExec, payload, PayloadSize)` | No dedicated ETW event | Bytes are staged before the protection flip | — |
| 4. Flip W -> X | `VirtualProtect(pExec, PayloadSize, PAGE_EXECUTE_READ, &dwOldProtection)` | ETW-TI, Event ID **7** (`Local Virtual Memory Protection Change` / `PROTECTVM`) | `BaseAddress`, `RegionSize`, `ProtectionMask = 0x20` (`PAGE_EXECUTE_READ`), `LastProtectionMask = 0x04` (`PAGE_READWRITE`), same calling/target PID. Windows 11 event v2/v3 adds `VaVadRegionType = 0x20000` (`MEM_PRIVATE`), `VaVadAllocationBase`, empty `VaVadMmfName`. | PPL anti-malware / EDR consumer only |
| 5. Execute | `CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)pExec, NULL, 0, &dwThreadId)` | `Microsoft-Windows-Kernel-Process`, Event ID **3** (`ThreadStart`) in an admin ETW session | `ProcessID` (loader PID), `ThreadID`, `Win32StartAddr = pExec` (the private, unbacked address from stages 2-4), `StartAddr` (thread bootstrap), `StackBase`, `TebBase` | Any elevated ETW session; not persisted by default |
| 6. Wait / cleanup | `WaitForSingleObject`, `CloseHandle`, `VirtualFree` | `Microsoft-Windows-Kernel-Process` Event ID 4 (`ThreadStop`) for the worker; no ETW-TI free event in this sequence | — | Admin ETW session |
| Shellcode bootstrap | PEB walk (`gs:[0x60]`), export resolution, API hashing | No kernel ETW event of its own | Runs from the unbacked RX region; inferred from stages 2, 4 and 5 and visible to memory scanners | In-memory sensors / memory forensics |

### Why ETW-TI and not Sysmon?

- `Microsoft-Windows-Threat-Intelligence` is the kernel-side provider that
  records `NtAllocateVirtualMemory` / `NtProtectVirtualMemory` events 6 and 7.
  Only a PPL anti-malware (ELAM-signed) consumer, such as an EDR sensor, can
  subscribe; a normal Administrator `logman` session gets **Access denied**.
  It is not an Event Log channel you can read with `Get-WinEvent` by default.
- Sysmon does **not** emit local `VirtualProtect` events and Sysmon Event ID 8
  is `CreateRemoteThread` (remote), not local `CreateThread`. A Sysmon-only
  configuration therefore cannot flag this loader from memory events; Sysmon
  Event ID 1 (`ProcessCreate`) can only show the command line with `-t`.
- `Microsoft-Windows-Kernel-Process` is available to an elevated ETW session
  and gives the `ThreadStart` half. The lab capture script below uses it to
  catch `Win32StartAddr` pointing outside every loaded image, so the behavioral
  lesson is reproducible without an EDR.

The Linux port has the same behavioral split: anonymous
`mmap(PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS)` -> copy ->
`mprotect(PROT_READ|PROT_EXEC)` -> call from a pthread. The auditd rule in the
main README logs the executable `mprotect` transition.

## Artifacts

### Sigma rule (ETW-TI RX flip)

[`sigma/win_etwti_local_rw_to_rx_flip.yml`](sigma/win_etwti_local_rw_to_rx_flip.yml)
flags ETW-TI Event ID 7 where `ProtectionMask` is `PAGE_EXECUTE_READ` (`0x20`)
and `LastProtectionMask` is `PAGE_READWRITE` (`0x04`).

- Field names follow the ETW-TI event schema. The rule lists decimal, `0x` and
  parenthesized value spellings because consumers render the masks differently
  (`32`, `0x20`, `32 (0x20)`). Some SIEMs prefix fields with `winlog.event_data.`
  or map the provider to a custom source; adjust the field names / logsource
  pipeline to match your collector.
- Windows 10 event 7 v1 has no VAD fields; the rule deliberately matches both
  v1 and v2/v3. On Windows 11 22H2+ collectors, add
  `VaVadRegionType: '0x20000'` (or `131072`) to narrow to `MEM_PRIVATE` pages
  and reduce JIT false positives.
- A schema-accurate, synthetic ETW-TI Event 6 + Event 7 fixture lives in
  [`samples/etwti_rw_to_rx.json`](samples/etwti_rw_to_rx.json) (not a live
  capture; useful for testing field mappings and Sigma conversions).
- False positives: browser / .NET / Java / V8 JIT compilers and some installers
  or DRM components commonly allocate private RW memory and flip it to RX.
  Filter signed runtimes in production, or use the VAD region field on
  Windows 11.

### Elevated ETW capture script (no EDR required)

[`etw/Capture-BlobcultTelemetry.ps1`](etw/Capture-BlobcultTelemetry.ps1)
reproduces the behavioral half on a plain Windows lab VM:

1. Starts an elevated `logman` ETW session for
   `Microsoft-Windows-Kernel-Process` (keywords `0x70` = Process + Thread +
   Image, GUID `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`).
2. Writes a harmless 1-byte `ret` payload (`0xC3`), encrypts it with
   `blobcult.exe gen-32`, and runs `blobcult.exe ... -q -t` to hit
   `VirtualAlloc` -> `VirtualProtect` -> `CreateThread` without real shellcode.
3. Stops the trace, converts the ETL to EVTX with built-in `tracerpt.exe`, and
   compares each `ThreadStart` `Win32StartAddr` against the process's
   `ImageLoad` `[ImageBase, ImageBase + ImageSize)` ranges.
4. Reports any thread entry point not backed by a loaded image and exits:

| Exit code | Meaning |
|-----------|---------|
| `0` | Sensor fired: an unbacked thread entry was observed |
| `1` | Capture completed but no unbacked thread entry was observed |
| `2` | Setup / privilege / capture / analysis error |

Run from an **elevated** PowerShell (it must be able to start a kernel ETW
session; a normal shell gets the explicit elevation error):

```powershell
powershell -ExecutionPolicy Bypass -File .\detections\etw\Capture-BlobcultTelemetry.ps1 -BlobcultPath .\blobcult.exe -KeepArtifacts
```

Pass `-SelfTest` (no elevation needed) to check the address-range logic, or
`-KeepArtifacts` to keep the ETL/EVTX/stdout/stderr files for inspection.
The script checks `blobcult.exe` at the repo root and in `demo\` by default.
It catches the unbacked `CreateThread` stage; the RX flip itself still requires
ETW-TI as described above.

## Lab walkthrough

Use [`../docs/02-loader-and-wx.md`](../docs/02-loader-and-wx.md). In short:

1. `demo\demo.ps1` -> EICAR is detected on disk, BLØBCULT-encrypted EICAR is
   not (scanner misses).
2. `Capture-BlobcultTelemetry.ps1` -> elevated ETW capture shows a thread
   starting at an address not backed by any loaded image (sensor catches).
3. With an ETW-TI-capable EDR, deploy the Sigma rule; the generated
   `VirtualProtect` RW -> RX event (`LastProtectionMask=4`, `ProtectionMask=32`)
   fires the rule.

## Limitations and honesty

This lab does not add evasion and deliberately stays visible. The loader is a
normal W^X user-mode loader; its weakness against defenders is behavioral:
the allocation, RX flip and unbacked thread entry exist regardless of how the
on-disk bytes were obfuscated. ETW-TI is PPL-gated by design; the Sigma rule is
a shippable artifact for sensors that already consume ETW-TI, while the
Kernel-Process script is the free, reproducible lab sensor. The PEB walk and
API-hash bootstrap produce no dedicated ETW event; they are observable through
the unbacked executable memory and thread entry they run from.
