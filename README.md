# BLØBCULT

A teaching tool for **red-team training**: a shellcode encryptor for C/C++ Windows
implants. It XOR-encrypts a raw payload and, separately, encrypts the XOR key with a
**self-brute-forcing** scheme so the loader can recover the key at runtime without the
key ever being stored. It then emits the C decrypt/XOR stubs for the operator to drop
into their own loader.

> ## ⚠️ Authorized lab use only
> This exists to teach how **scantime (static) signature evasion** works and, just as
> importantly, **where it fails**. Use it only in an isolated VM you own, with payloads
> **you** generated, against machines you are explicitly authorized to test. XOR is **not**
> cryptography - it defeats trivial on-disk signature scanning and nothing else.
>
> **Never upload samples to VirusTotal** - it shares your files with every AV vendor and
> burns the technique (and, on a real engagement, is an OPSEC incident). Scan locally. See
> [`demo.md`](demo.md).

## What it actually teaches

1. **Static signatures** live in the bytes on disk. XOR scrambles them, so a naive scanner
   no longer matches.
2. **Self-brute-forcing key** - the key is *not* embedded (that would be its own signature).
   The loader tries all 256 single-byte values until a known marker decrypts, recovering the
   key. Tiny key space is the point: it stops *static* scanning, not *behavioral* detection.
3. **Behavioral detection still wins.** Once the payload decrypts and runs, the loader's
   `VirtualAlloc`/`VirtualProtect`/`CreateThread` and the shellcode's PEB-walk bootstrap are
   exactly what EDR watches. **Encrypting the file hides the bytes, not the behavior.** That
   gap is the whole lesson.

Random key material (generated keys, the hint byte, and the single-byte key mask) comes from
Windows CNG via `BCryptGenRandom`. If the CSPRNG cannot be reached, the tool exits with an
error instead of falling back to `rand()`. The payload transform is still XOR, not
cryptography.

## Before vs After - static detection

A raw payload is flagged by multiple AV engines on static scan; the same payload
after BLØBCULT encryption is **not flagged on disk**. The XOR transform destroys
the byte-pattern signatures scanners rely on.

### Before - raw payload (9/68 engines flag it)

![Before - raw payload flagged by 9 AV engines](docs/images/before-detection.png)

A raw payload gets flagged by CrowdStrike, DeepInstinct, Elastic, SentinelOne,
and others - standard static signature matching on known byte patterns.

### After - BLØBCULT encrypted payload (0 detections)

The same payload after BLØBCULT encryption: **0 static detections**. XOR
scrambles every byte-pattern signature the scanners rely on - the file looks
like random data on disk.
![Before - raw payload flagged by 9 AV engines](docs/images/after_enc.png)
> **This is the whole lesson.** Static evasion works because scanners pattern-match
> *bytes on disk*. XOR changes those bytes. But once the loader decrypts and runs the
> payload, the **behavior** (VirtualAlloc → VirtualProtect → CreateThread, PEB walk)
> is exactly what EDR watches - and that still gets caught. Encrypting the file hides
> the bytes, not the behavior.

Reproduce it yourself with `demo.ps1` (uses the harmless EICAR test string, no real
payload needed) or with your own lab shellcode - see [`demo.md`](demo.md). **Never
upload samples to VirusTotal** - it shares your files with every vendor and burns the
technique.

## Build

### Windows — MinGW (`C:\MinGW\bin` on PATH) or MSVC

```bash
gcc main.c io.c terminal.c -O2 -o blobcult.exe -Wall
```
```powershell
cl /utf-8 /O2 main.c io.c terminal.c /Fe:blobcult.exe   # MSVC
```
Toolchain defines (`_WIN32_WINNT`, `__USE_MINGW_ANSI_STDIO`) are baked into
`include/utils.h`, so a plain `gcc *.c` works on old msvcrt MinGW, UCRT MinGW, and MSVC.

### Linux — GCC or Clang

```bash
gcc main.c io.c terminal.c -O2 -o blobcult -Wall -lpthread
```
On non-Windows platforms a small type shim (`include/compat.h`) stands in for
`<windows.h>`, and the platform calls map to their POSIX equivalents: CSPRNG via
`getrandom(2)`, file I/O via `open`/`read`/`write`, and the optional `-t` loader via
`mmap` → `mprotect` → `pthread_create`. The behavioral lesson is identical — on Linux
the `mprotect(...PROT_EXEC)` on an anonymous mapping is the signal eBPF/auditd watch.

The XOR kernel uses SSE2 when the CPU supports it (runtime-checked), with a portable
scalar fallback.

## Usage

```
blobcult <key | gen-SIZE> <input.bin> <out.bin> [-p] [-q] [-t] [-c|-ps]
```

| Arg | Meaning |
|-----|---------|
| `gen-SIZE` | generate a random SIZE-byte key, `SIZE` 1-9999 decimal (e.g. `gen-128`) |
| `<key>` | or pass a literal key string to use |
| `input.bin` | raw payload to encrypt (shellcode `.bin`, **not** an `.exe`) |
| `out.bin` | encrypted output (the key is written to `Key.bin`) |
| `-p` | also print plaintext components |
| `-q` | quiet - omit the (large) shellcode hex dump |
| `-t` | **execute** the decrypted payload locally (VM only!) |
| `-c` | emit only the C byte-array form of the shellcode |
| `-ps` | emit only the PowerShell byte-array form |

Without `-c`/`-ps`, both output forms are printed. Use one flag to halve the dump.

Emitted code and byte arrays go to **stdout**; the banner, progress/error messages and
usage-on-error go to **stderr**, so
`blobcult gen-32 payload.bin payload_enc.bin -c > loader_dump.c` captures only generated
C code. Exit codes: `0` success, `1` usage/argument error, `2` file I/O error, `3` runtime
failure (allocation, CSPRNG, or payload test).

```bash
# generate shellcode in your lab, then:
blobcult gen-32 payload.bin payload_enc.bin -q
```

`-t` runs the payload via a W^X loader (`VirtualAlloc` RW → `VirtualProtect` RX →
`CreateThread`). Only use it on **raw shellcode you generated**, in a VM. It does **not**
work on a PE/`.exe` - those need a real loader, not a raw thread entry.

## Layout

```
main.c            driver: arg parsing, key gen, encrypt, emit stubs, optional -t test
io.c              ReadFileContents / WriteFileContents (Win32)
terminal.c        PrintHexArray / PrintShellcodePowerShell
include/
  utils.h         common includes, logging macros, toolchain feature defines
  crypto.h        Xor, CreateEncryptedKey, EncryptKey (header-only)
  io.h            file I/O declarations
  terminal.h      output declarations
  banners.h       banner, usage, emitted decrypt/XOR stub templates
docs/
  01-shellcode-anatomy.md   how shellcode finds the Windows API (PEB walk, API hashing)
demo.ps1          lab harness: EICAR before/after scan (local AV, no VirusTotal)
demo.md           the scantime-vs-behavioral lesson plan + ATT&CK mapping
```

## Map to MITRE ATT&CK

- **T1027** Obfuscated Files or Information - what the encryptor demonstrates.
- **T1055 / T1106** in-memory execution / native API - what the loader + bootstrap trip.
