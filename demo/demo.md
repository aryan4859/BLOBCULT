# BLØBCULT scantime-evasion demo (lab only)

**Run everything below in an isolated VM you own. Snapshot first. Never upload any
sample to VirusTotal — it shares your files with every AV vendor and burns the
technique (and, on a real engagement, is an OPSEC incident).**

## Part 1 — Static signature evasion (safe, uses EICAR)

`demo.ps1` does this automatically. It uses **EICAR**, the industry-standard
harmless AV *test* file (not malware, not shellcode), so you can see the
before/after without any real payload.

```powershell
# admin shell, Tamper Protection OFF, blobcult.exe next to the script
.\demo.ps1
```

Expected result:

| File | Detected? | Why |
|------|-----------|-----|
| `eicar_normal.bin` | **Yes** | AV has a signature for the EICAR string |
| `eicar_blobcult.bin` | **No** | XOR scrambles the bytes → the signature no longer matches on disk |

**Lesson:** XOR encryption defeats *static, on-disk* signature matching. That is the
entire scope of what BLØBCULT does. **The scanner misses.**

## Part 2 — Why that is NOT "evading AV" (behavioral half)

Static evasion ≠ runtime evasion. The file on disk looks clean; the `-t` loader's
behavior does not. You do **not** need real shellcode to see this: a 1-byte `ret`
stub (`0xC3`) goes through the exact same loader sequence.

The loader's sequence (`TestPayload()` in `main.c`):

```text
VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
  → memcpy(decrypted bytes)
  → VirtualProtect(addr, size, PAGE_EXECUTE_READ)
  → CreateThread(..., addr as entry point)
```

It uses W^X (RW → RX, never RWX). That allocation, protection flip, and thread
start are visible in memory telemetry regardless of how well XOR hid the bytes on
disk. **The sensor catches.**

### Reproduce the behavioral half (no real payload)

The full lab is [`../docs/02-loader-and-wx.md`](../docs/02-loader-and-wx.md); the
telemetry reference and artifacts are in [`../detections/README.md`](../detections/README.md).
From an **elevated** PowerShell in the repo root:

```powershell
powershell -ExecutionPolicy Bypass -File .\detections\etw\Capture-BlobcultTelemetry.ps1 `
    -BlobcultPath .\blobcult.exe
```

This starts an elevated ETW session for `Microsoft-Windows-Kernel-Process`, writes
a harmless 1-byte `ret` (`0xC3`), runs `blobcult gen-32 ret.bin ret_enc.bin -q -t`,
and checks each `ThreadStart.Win32StartAddr` against the process's loaded-image
ranges. It exits `0` when it sees a thread start at an unbacked address — the
loader executing its private RX region.

For an EDR/PPL collector allowed to consume
`Microsoft-Windows-Threat-Intelligence`, deploy
[`../detections/sigma/win_etwti_local_rw_to_rx_flip.yml`](../detections/sigma/win_etwti_local_rw_to_rx_flip.yml).
It flags the ETW-TI `PROTECTVM` event (Event ID 7) where
`LastProtectionMask=0x04` (RW) flips to `ProtectionMask=0x20` (RX); the earlier
`ALLOCVM` event (Event ID 6) and the thread start complete the sequence.

> **Sensor availability:** ETW-TI events 6/7 require a PPL anti-malware consumer
> (normal `logman` gets Access denied). Sysmon has no local `VirtualProtect` or
> local `CreateThread` event. The Kernel-Process capture script is the free lab
> sensor for the `CreateThread` half.

### Optional: your own lab payload

If you also want to watch a real shellcode stub get flagged at execution:

```bash
# in your lab VM, with Metasploit installed:
msfvenom -p windows/x64/exec CMD=calc.exe EXITFUNC=thread -f raw -o calc.bin
```

Then encrypt with `blobcult gen-32 calc.bin calc_enc.bin -q`, scan `calc_enc.bin`
on disk (typically not flagged), and run it through a loader with Defender
real-time + behavioral protection on. **The file went undetected; the behavior did
not.** Only do this with payloads you generated, in a VM you own.

## Map to ATT&CK

- **T1027** Obfuscated Files or Information — what BLØBCULT demonstrates (scanner misses).
- **T1055** Process Injection / in-memory execution — the behavioral signal defenders catch.
- **T1106** Native API — the loader's allocation/protection/thread-start path and the shellcode bootstrap.

## Rules

- VM only, snapshot first, host-only or no network.
- Local scanners only (ClamAV, or Defender in no-submit mode). **No VirusTotal.**
- Only payloads you generated, only machines you own or are authorized to test.
