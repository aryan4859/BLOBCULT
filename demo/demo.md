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
entire scope of what BLØBCULT does.

## Part 2 — Why that is NOT "evading AV" (behavioral half)

Static evasion ≠ runtime evasion. To show it, you need real shellcode, which you
generate yourself in the lab (benign `calc.exe` stub — the standard teaching payload):

```bash
# in your lab VM, with Metasploit installed:
msfvenom -p windows/x64/exec CMD=calc.exe EXITFUNC=thread -f raw -o calc.bin
```

Then:

1. **Scan `calc.bin`** (Part 1 method) → flagged. The msfvenom stub is signatured.
2. **`blobcult gen-32 calc.bin calc_enc.bin`**, scan `calc_enc.bin` → not flagged on disk.
3. **Now run `calc_enc.bin` through a loader with Defender real-time + behavioral ON.**
   Watch it get killed *at execution* even though the file wasn't flagged on disk.

**The punchline for students:** the file went undetected, the *behavior* did not.
A loader that does `VirtualAlloc(RWX)` + `CreateThread` on a decrypted buffer is a
textbook behavioral tell. Scantime packers like this are step one, not the finish line.

## Map to ATT&CK

- **T1027** Obfuscated Files or Information — what BLØBCULT demonstrates.
- **T1055** Process Injection / in-memory execution — the behavioral signal defenders catch.

## Rules

- VM only, snapshot first, host-only or no network.
- Local scanners only (ClamAV, or Defender in no-submit mode). **No VirusTotal.**
- Only payloads you generated, only machines you own or are authorized to test.
