# 02 - Scanner misses, sensor catches (the `-t` loader)

> **Isolated lab VM only, snapshot first.** Everything below uses harmless
> payloads (EICAR for the scanner half, a 1-byte `ret` stub for the loader
> half). Never upload samples to VirusTotal. See
> [`../detections/README.md`](../detections/README.md) for the full telemetry
> map and artifact details.

BLØBCULT proves two different things. XOR hides bytes **on disk** from static
scanners. It does nothing about what the `-t` loader does **in memory**.

## What the loader emits

`TestPayload()` in [`../main.c`](../main.c) executes this sequence on Windows:

1. `VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)` -
   private, unbacked RW allocation.
2. `memcpy(pExec, decrypted_payload, size)` - copy the decrypted bytes.
3. `VirtualProtect(pExec, size, PAGE_EXECUTE_READ, &old)` - RW -> RX flip
   (W^X, never RWX).
4. `CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)pExec, NULL, 0, &tid)` -
   start a thread at the first byte of that allocation.
5. `WaitForSingleObject` -> `CloseHandle` -> `VirtualFree`.

Then the payload runs. A real shellcode stub walks the PEB
(`gs:[0x60]`) and hashes API names to resolve its imports; none of that is a
separate kernel event (see [`01-shellcode-anatomy.md`](01-shellcode-anatomy.md)).
It shows up because the code is executing from an unbacked RX region.

| Stage | Observable event | Key fields | Visibility |
|-------|------------------|------------|------------|
| Allocate RW | ETW-TI **Event 6** (`Local Virtual Memory Allocation`) | same calling/target PID, `AllocationType=0x3000`, `ProtectionMask=0x04` (RW) | PPL anti-malware / EDR only |
| Protect RX | ETW-TI **Event 7** (`Local Virtual Memory Protection Change`) | `ProtectionMask=0x20` (RX), `LastProtectionMask=0x04` (RW), `BaseAddress`, `RegionSize`; Win11 v2/v3 adds `VaVadRegionType=0x20000` (MEM_PRIVATE) | PPL anti-malware / EDR only |
| CreateThread | `Microsoft-Windows-Kernel-Process` **Event 3** (`ThreadStart`) | `ProcessID`, `ThreadID`, `Win32StartAddr = pExec` (equals the allocation address), `StartAddr` | Any elevated ETW session |
| PEB walk / API hashing | No dedicated ETW event | code lives in the unbacked RX region | Memory scanner / in-memory telemetry |

**Availability caveat:** ETW-TI is restricted to PPL anti-malware consumers, so
plain `logman` and Sysmon cannot read Events 6/7. Sysmon Event ID 8 is
`CreateRemoteThread` (remote), not local `CreateThread`, and Sysmon has no
local `VirtualProtect` event. The lab capture script below uses the
admin-accessible `Microsoft-Windows-Kernel-Process` provider for the
`ThreadStart` half; the Sigma rule in
[`../detections/sigma/`](../detections/sigma/win_etwti_local_rw_to_rx_flip.yml)
is ready for an EDR that already consumes ETW-TI.

## Reproduce it

### 1. Scanner misses (EICAR, static half)

Build the binary next to `demo.ps1`, then run the existing EICAR demo from an
elevated shell in the isolated VM (same prerequisites as [`../demo/demo.md`](../demo/demo.md)):

```powershell
gcc *.c -O2 -o demo\blobcult.exe -Wall
powershell -ExecutionPolicy Bypass -File .\demo\demo.ps1
```

Expected result:

| File | Static scanner | Why |
|------|----------------|-----|
| `eicar_normal.bin` | detected | EICAR signature matches the bytes on disk |
| `eicar_blobcult.bin` | **not detected** | XOR destroyed the byte signature |

That is all the packer does: **the scanner misses**.

### 2. Sensor catches (benign `-t` run, behavioral half)

From an **elevated** PowerShell in the repo root:

```powershell
powershell -ExecutionPolicy Bypass -File .\detections\etw\Capture-BlobcultTelemetry.ps1 `
    -BlobcultPath .\demo\blobcult.exe
```

The script creates a scratch directory, writes a 1-byte `ret` payload
(`0xC3`), encrypts it with `blobcult gen-32`, runs `blobcult ... -q -t`,
captures `Microsoft-Windows-Kernel-Process` ProcessStart/ThreadStart/ImageLoad
events, converts the ETL with `tracerpt.exe`, and checks every
`ThreadStart.Win32StartAddr` against the process's loaded-image ranges.

Expected shape (PID/TID/addresses/counts vary by run and Windows build; thread starts for the loader's worker are what matter):

```text
[*] Loader PID 6120: 1 ProcessStart, 2 ThreadStart, 42 ImageLoad event(s) captured.
[ ] Thread 6120: Win32StartAddr 0x7FF6C1A01000 -> C:\...\blobcult.exe (image-backed)
[!] Thread 6144: Win32StartAddr 0x1D4A2B00000 -> NOT inside any loaded image (unbacked memory)
[+] DETECTED: 1 thread(s) started at an unbacked address. The -t loader's CreateThread(pExec) is visible.
```

Exit code `0` means the sensor fired; `1` means the capture succeeded but no
unbacked thread start was seen; `2` means setup/elevation/capture failed. The
`Win32StartAddr` in the thread event matches the `BaseAddress` of the private
allocation from the loader's `CreateThread(pExec)` call. The ETL/EVTX are
removed unless you pass `-KeepArtifacts`.

Manual equivalent for the loader (run in a scratch directory so `Key.bin` and
the encrypted file stay out of the repo):

```powershell
[IO.File]::WriteAllBytes("$PWD\ret.bin", [byte[]]@(0xC3))
& $blobcult gen-32 ret.bin ret_enc.bin -q -t | Out-Null
```

`0xC3` is x64/x86 `ret`; the thread returns immediately. Don't feed EICAR to
`-t`: it is ASCII text, not machine code, so the thread would execute it and
crash after producing the loader events. The 1-byte stub demonstrates the same
allocation/protection/thread-start telemetry without any real payload.

### 3. EDR / ETW-TI rule (the RX flip)

On a lab machine with an EDR or collector allowed to subscribe to
`Microsoft-Windows-Threat-Intelligence`, deploy
[`../detections/sigma/win_etwti_local_rw_to_rx_flip.yml`](../detections/sigma/win_etwti_local_rw_to_rx_flip.yml).
During the `-t` run, the sensor records the full sequence for the loader PID:

```text
ETW-TI Event 6:  BaseAddress=0x...  RegionSize=0x1000  AllocationType=0x3000  ProtectionMask=4  (RW)
ETW-TI Event 7:  BaseAddress=0x...  RegionSize=0x1000  ProtectionMask=32 (0x20 RX)  LastProtectionMask=4 (0x04 RW)
Win11 v2/v3:     VaVadRegionType=0x20000 (MEM_PRIVATE), VaVadMmfName="" (unbacked)
ThreadStart E3:  Win32StartAddr=0x... (same address)
```

The Sigma rule fires on Event 7 with `ProtectionMask=0x20` and
`LastProtectionMask=0x04` on the same process (`CallingProcessId ==
TargetProcessId`). Windows 11 event versions 2/3 also expose
`VaVadRegionType`; add `'0x20000'` to the rule when your collector provides it
to narrow to private memory. See the sample event fixture and mappings in
[`../detections/samples/etwti_rw_to_rx.json`](../detections/samples/etwti_rw_to_rx.json)
and [`../detections/README.md`](../detections/README.md).

No EDR in your lab? Part 2 still demonstrates the behavioral half with the
built-in ETW script: the loader starts a thread outside every loaded image.
The Sigma rule is the same detection shape for ETW-TI sensors.

## The punchline

- **The scanner sees bytes on disk.** XOR changed them, so EICAR's signature
  no longer matches. The file looks clean.
- **The sensor sees behavior.** The loader still allocates private RW memory,
  flips it to RX, and starts a thread there. Those events exist whether the
  payload is EICAR-sized, a benign `ret`, or a real implant.
- **The bootstrap runs from unbacked memory.** PEB walking and API hashing do
  not need a kernel event to be suspicious; the unbacked executable region and
  thread entry point are already the signal.
- **JIT false positives are tunable.** Browsers, .NET, Java and V8 also flip
  RW -> RX; filter signed runtimes or use `VaVadRegionType` on Windows 11.

## Map to ATT&CK

- **T1027** Obfuscated Files or Information - XOR (scanner misses).
- **T1055** Process Injection / **T1106** Native API - in-memory execution,
  shellcode bootstrap (sensor catches).

Cleanup: remove `demo\eicar_*.bin`, `Key.bin`, and any scratch files from the
VM; revert the snapshot when finished.
