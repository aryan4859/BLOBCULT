# BLØBCULT

A teaching tool for **red-team training**: a shellcode encryptor for C/C++ implants
on Windows and Linux. It XOR-encrypts a raw payload and, separately, encrypts the
XOR key with a **self-brute-forcing** scheme so the loader can recover the key at
runtime without the key ever being stored. It then emits the C decrypt/XOR stubs
for the operator to drop into their own loader.

> ## ⚠️ Authorized lab use only
> This exists to teach how **scantime (static) signature evasion** works and, just as
> importantly, **where it fails**. Use it only in an isolated VM you own, with payloads
> **you** generated, against machines you are explicitly authorized to test. XOR is **not**
> cryptography - it defeats trivial on-disk signature scanning and nothing else.
>
> **Never upload samples to VirusTotal** - it shares your files with every AV vendor and
> burns the technique (and, on a real engagement, is an OPSEC incident). Scan locally. See
> [`demo/demo.md`](demo/demo.md).

## What it actually teaches

1. **Static signatures** live in the bytes on disk. XOR scrambles them, so a naive scanner
   no longer matches.
2. **Self-brute-forcing key** - the key is *not* embedded (that would be its own signature).
   The loader tries all 256 single-byte values until a known marker decrypts, recovering the
   key. Tiny key space is the point: it stops *static* scanning, not *behavioral* detection.
3. **Behavioral detection still wins.** Once the payload decrypts and runs, the loader's
   `VirtualAlloc`/`VirtualProtect`/`CreateThread` on Windows or anonymous `mmap` RW →
   `mprotect(PROT_EXEC)` → call on Linux, plus the shellcode's bootstrap, are exactly what
   EDR watches. **Encrypting the file hides the bytes, not the behavior.** That gap is the
   whole lesson.

Random key material (generated keys, the hint byte, and the single-byte key mask) comes from
the platform CSPRNG: `BCryptGenRandom` on Windows and `getrandom(2)` (with a `/dev/urandom`
fallback) on Linux. If the CSPRNG cannot be reached, the tool exits with an error instead
of falling back to `rand()`. The payload transform is still XOR, not cryptography.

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
> payload, the **behavior** (VirtualAlloc → VirtualProtect → CreateThread on Windows;
> anonymous `mmap` → `mprotect(PROT_EXEC)` → call on Linux, plus the bootstrap) is exactly
> what EDR watches - and that still gets caught. Encrypting the file hides the bytes, not
> the behavior.

Reproduce it yourself with `demo.ps1` (the Windows lab harness, using the harmless EICAR
test string, no real payload needed) or with your own lab shellcode - see
[`demo/demo.md`](demo/demo.md). For the behavioral half, use the benign `-t` telemetry
lab in [`docs/02-loader-and-wx.md`](docs/02-loader-and-wx.md) and the detection artifacts
in [`detections/`](detections/README.md). The Linux build covers the same lesson with
`-t` and the `.so` stub.
**Never upload samples to VirusTotal** - it shares your files with every vendor and burns
the technique.

## Build

Requires MinGW (`C:\MinGW\bin` on PATH) or MSVC on Windows, or GCC/Clang on Linux.

```bash
# Linux
gcc *.c -O2 -o blobcult

# Windows (MinGW)
gcc *.c -O2 -o blobcult.exe -Wall
```
```powershell
cl /utf-8 /O2 main.c io.c terminal.c random.c /Fe:blobcult.exe   # MSVC
```
Toolchain defines (`_WIN32_WINNT`, `__USE_MINGW_ANSI_STDIO`) are baked into
`include/utils.h`, so a plain `gcc *.c` works on old msvcrt MinGW, UCRT MinGW, and MSVC.
The same header supplies the POSIX type shims on Linux. The XOR kernel uses SSE2 when
the CPU supports it (runtime-checked on 32-bit GCC), with a portable scalar fallback.
On Linux, `-t` uses `pthread_create`; on glibc older than 2.34 add `-pthread` to the
link line.

## Usage

```
blobcult <key | gen-SIZE> <input.bin> <out.bin> [-p] [-q] [-t] [-c|-ps|-so]
```

| Arg | Meaning |
|-----|---------|
| `gen-SIZE` | generate a random SIZE-byte key, `SIZE` 1-9999 decimal (e.g. `gen-128`) |
| `<key>` | or pass a literal key string to use |
| `input.bin` | raw payload to encrypt (shellcode `.bin`, **not** an `.exe`/ELF) |
| `out.bin` | encrypted output (the key is written to `Key.bin`) |
| `-p` | also print plaintext components |
| `-q` | quiet - omit the (large) shellcode hex dump |
| `-t` | **execute** the decrypted payload locally (VM only!) |
| `-c` | emit only the C byte-array form of the shellcode |
| `-ps` | emit only the PowerShell byte-array form (Windows only) |
| `-so` | emit only the Linux `.so` constructor stub (Linux only) |

Without `-c`/`-ps` on Windows (or `-c`/`-so` on Linux), both output forms are printed.
Use one flag to emit only that form.

Emitted code and byte arrays go to **stdout**; the banner, progress/error messages and
usage-on-error go to **stderr**, so
`blobcult gen-32 payload.bin payload_enc.bin -c > loader_dump.c` captures only generated
C code. Exit codes: `0` success, `1` usage/argument error, `2` file I/O error, `3` runtime
failure (allocation, CSPRNG, or payload test).

```bash
# generate a key and encrypt a lab payload, then:
blobcult gen-32 payload.bin payload_enc.bin -q
```

On Windows, `-t` runs the payload via a W^X loader (`VirtualAlloc` RW → `VirtualProtect`
RX → `CreateThread`). On Linux, the equivalent is anonymous `mmap(PROT_READ|PROT_WRITE)` →
`mprotect(PROT_READ|PROT_EXEC)` → `pthread_create`. Neither path maps RWX. Only use `-t`
on **raw shellcode you generated**, in a VM. It does **not** work on a PE/`.exe` or ELF
binary - those need a real loader, not a raw thread entry.

### Linux `.so` constructor stub

`-so` (or the default output on Linux) prints a self-contained C constructor block that
reads `Key.bin` and the encrypted payload, recovers the key, decrypts in memory, then
executes via the same `mmap` → `mprotect(PROT_EXEC)` path. Paste the
`// --- Linux .so constructor loader` block into `loader.c`, then build and run it in an
isolated lab:

```bash
gcc -shared -fPIC -O2 -o payload.so loader.c
LD_PRELOAD=./payload.so /bin/true
```

The stub is still emitted with `-q` (only the large shellcode hex dump is suppressed), so
`blobcult gen-32 payload.bin out.bin -q -so` emits it without dumping the payload bytes.
The default payload path is the `<out.bin>` passed to `blobcult`; override it with the
`BLOBCULT_PAYLOAD` environment variable. The constructor is the Linux analogue of the
PowerShell byte-array form - a paste-ready loader representation, not a new capability.

### Linux behavioral signal

On Linux the detection lesson is the same as on Windows. The encrypted file on disk is
not the signal; the transition from writable to executable memory is. The loader performs
an anonymous `mmap(PROT_WRITE)` followed by `mprotect(..., PROT_EXEC)` and then calls the
region. That RW → RX transition on anonymous memory is visible to auditd/eBPF syscall
tracing and shows up in `/proc/<pid>/maps` as an anonymous `r-xp` mapping. For example,
auditd can log executable `mprotect` calls (tune and test the rule in your lab):

```bash
auditctl -a always,exit -F arch=b64 -S mprotect -F 'a2&4' -k exec_mprotect
```

The same behavioral gap the README shows on Windows applies here: XOR hides byte patterns
on disk, not the executable-memory behavior at runtime.

### Windows behavioral telemetry and detection

The exact events emitted by `-t` on Windows (`VirtualAlloc` RW -> `VirtualProtect` RX ->
`CreateThread` at the unbacked region), their ETW fields, and their availability caveats
(ETW-TI is PPL-gated; Sysmon does not log local `VirtualProtect`/`CreateThread`) are
documented in [`detections/README.md`](detections/README.md). The reproducible lab is
[`docs/02-loader-and-wx.md`](docs/02-loader-and-wx.md):

- [`detections/sigma/win_etwti_local_rw_to_rx_flip.yml`](detections/sigma/win_etwti_local_rw_to_rx_flip.yml) -
  Sigma rule for the ETW-TI local `PROTECTVM` RW -> RX flip (for an EDR/PPL ETW-TI consumer).
- [`detections/etw/Capture-BlobcultTelemetry.ps1`](detections/etw/Capture-BlobcultTelemetry.ps1) -
  elevated lab ETW capture (no EDR required) that runs a benign 1-byte `ret` stub through
  `-t` and flags a `ThreadStart` whose `Win32StartAddr` is outside every loaded image.

## Layout

```
main.c            driver: arg parsing, key gen, encrypt, emit stubs, optional -t test
io.c              ReadFileContents / WriteFileContents (Win32 or POSIX)
random.c          FillRandomBytes (BCryptGenRandom / getrandom)
terminal.c        PrintHexArray / PrintShellcodePowerShell
include/
  utils.h         common includes, POSIX type shims, logging macros, toolchain defines
  crypto.h        Xor, CreateEncryptedKey, EncryptKey (header-only)
  random.h        FillRandomBytes declaration
  io.h            file I/O declarations
  terminal.h      output declarations
  banners.h       banner, usage, emitted decrypt/XOR and Linux .so stub templates
docs/
  01-shellcode-anatomy.md   how shellcode finds the Windows API (PEB walk, API hashing)
  02-loader-and-wx.md       lab: scanner misses (EICAR) vs sensor catches (-t loader ETW)
detections/
  README.md                 observable -t loader events, availability caveats, tuning
  sigma/win_etwti_local_rw_to_rx_flip.yml   Sigma rule: local ETW-TI RW -> RX flip
  etw/Capture-BlobcultTelemetry.ps1         elevated ETW lab sensor (unbacked ThreadStart)
  samples/etwti_rw_to_rx.json               synthetic ETW-TI event shape for rules/testing
demo/
  demo.ps1        lab harness: EICAR before/after scan (local AV, no VirusTotal)
  demo.md         scantime-vs-behavioral lesson plan + ATT&CK mapping
```

## Map to MITRE ATT&CK

- **T1027** Obfuscated Files or Information - what the encryptor demonstrates.
- **T1055 / T1106** in-memory execution / native API - what the loader + bootstrap trip.
