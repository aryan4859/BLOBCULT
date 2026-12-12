# 01 - Shellcode anatomy (what's inside the blob)

> Teaching note for the BLØBCULT lab. Concepts only - generate runnable payloads
> yourself with `msfvenom` in an isolated VM. Lab use only.

## The cold-start problem

Shellcode is a raw byte array that begins executing at byte 0, wherever it landed
in memory. Unlike a normal EXE, the OS loader did **nothing** for it: no resolved
imports, no fixed load address, no `.data`. Two hard constraints follow:

1. **Position-independent (PIC).** It can't assume where it is - no hardcoded
   addresses; everything is relative (`call`/`pop` tricks, RIP-relative on x64).
2. **No imports.** It can't "call `WinExec`" - nothing resolved that. It must
   *find* the Windows APIs itself, from scratch, using only what's already mapped.

Every strange feature of shellcode falls out of those two facts.

## Bootstrap: finding the Windows API with nothing to start from

`ntdll.dll` and `kernel32.dll` are always mapped, and the OS guarantees the **PEB**.

**Step 1 - get the PEB** (x64 at a fixed segment offset; x86 uses `fs:[0x30]`):
```asm
    mov rax, gs:[0x60]        ; RAX = PEB
```

**Step 2 - walk the loaded-module list** to find kernel32's base:
```
PEB (+0x18) -> PEB_LDR_DATA
            -> InLoadOrderModuleList   (doubly-linked LDR_DATA_TABLE_ENTRY list)
                 entry -> DllBase       (module base in memory)
                 entry -> BaseDllName   (UNICODE_STRING, e.g. "KERNEL32.DLL")
```
Loop entries, match the name, keep `DllBase`.

**Step 3 - parse kernel32's export directory** (IMAGE_EXPORT_DIRECTORY):
```
AddressOfNames        -> RVAs of name strings
AddressOfNameOrdinals -> name index -> function index
AddressOfFunctions    -> RVAs of the code
```
Find the name you want, map through the ordinal to `AddressOfFunctions`, add the
base. Resolve **`GetProcAddress`** + **`LoadLibraryA`** once and you can get anything.

## API hashing - why the names look scrambled

Carrying literal API strings is bulky and a huge static signature (AV greps for
clusters of known API names). So shellcode **hashes** each export name at runtime
and compares to a precomputed constant - traditionally `ror13`:
```
h = 0
for each char: h = ror(h, 13); h += char
compare h to target (e.g. a 4-byte constant per API)
```
A blob full of 32-bit constants plus a little rotate loop = the API resolver.

## Why this matters for detection

The whole bootstrap is a **behavioral fingerprint**:

- `gs:[0x60]` + Ldr walk, executing from memory that isn't a legit module, is
  suspicious by itself - memory scanners and EDRs look for exactly this.
- The `ror13` hash-search loop is a standard heuristic signature.
- None of it is on disk until execution.

**That's the core BLØBCULT lesson:** XOR hides the *bytes* on disk (beats the
scanner); it does nothing about the *behavior* once decrypted and running (the EDR
sees the PEB walk + unbacked executable memory). See `docs/02-loader-and-wx.md`.

## Map to ATT&CK
- **T1027** Obfuscated Files or Information - what the encryptor does.
- **T1106 / T1055** native API use / in-memory execution - what the bootstrap trips.
