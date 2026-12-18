/* BLØBCULT — banner, usage, and the C snippets the tool emits. Lab only.
 * NOTE: KeyDecryptionFunction / XorFunction are printf format strings. The only
 * conversion specifiers are the intended ones (filled from the sizes/hint byte);
 * keep any literal '%' in emitted code escaped as '%%'. */
#pragma once

static const char* Banner =
    "\n"
    " ▄▄▄▄▄▄    ▄▄          ▄▄▄▄ ▄  ▄▄▄▄▄▄       ▄▄▄▄   ▄▄    ▄▄  ▄▄        ▄▄▄▄▄▄▄▄ \n"
    " ██▀▀▀▀██  ██         ██▀▀███  ██▀▀▀▀██   ██▀▀▀▀█  ██    ██  ██        ▀▀▀██▀▀▀ \n"
    " ██    ██  ██        ██  ▄███  ██    ██  ██▀       ██    ██  ██           ██    \n"
    " ███████   ██        ██▄██ ██  ███████   ██        ██    ██  ██           ██    \n"
    " ██    ██  ██        ███▀  ██  ██    ██  ██▄       ██    ██  ██           ██    \n"
    " ██▄▄▄▄██  ██▄▄▄▄▄▄  ███▄▄██   ██▄▄▄▄██   ██▄▄▄▄█  ▀██▄▄██▀  ██▄▄▄▄▄▄     ██    \n"
    " ▀▀▀▀▀▀▀   ▀▀▀▀▀▀▀▀ ▀▀ ▀▀▀▀    ▀▀▀▀▀▀▀      ▀▀▀▀     ▀▀▀▀    ▀▀▀▀▀▀▀▀     ▀▀    \n"
    "\n"
    " BLØBCULT :: XOR shellcode encryptor (self-brute-forcing key)\n"
    " red-team teaching lab -- authorized use only\n\n";

static const char* Usage =
    "Usage: blobcult <key|gen-SIZE> <shellcode.bin> <out.bin> [-p] [-q] [-t] [-c|-ps]\n"
    "  key|gen-SIZE  literal key, or generate a 1-9999-byte key (e.g. gen-128)\n"
    "  shellcode.bin raw payload to encrypt\n"
    "  out.bin       encrypted output (key written to Key.bin)\n"
    "  -p  print plaintext components   -q  quiet (omit shellcode)   -t  test locally\n"
    "  -c  emit only the C array        -ps emit only the PowerShell array\n"
    "Generated code is written to stdout; diagnostics go to stderr.\n\n";

/* Emitted decrypt stub for the student's loader. Args: (SIZE_T keySize, BYTE hint). */
static const char* KeyDecryptionFunction =
    "// --- paste into your loader: recover the %zu-byte key, hint 0x%02X ---\n"
    "void DecryptKey(unsigned char hint, unsigned char* enc, unsigned char* out, int n) {\n"
    "    unsigned char kb = 0;\n"
    "    while ((unsigned char)(enc[0] ^ kb) != hint) kb++;   // 1-byte brute force\n"
    "    for (int i = 0; i < n; i++) out[i] = (unsigned char)((enc[i] ^ kb) - i);\n"
    "}\n";

/* Emitted XOR stub for the student's loader. Args: (SIZE_T scSize, SIZE_T keySize). */
static const char* XorFunction =
    "// --- paste into your loader: XOR %zu shellcode bytes with the %zu-byte key ---\n"
    "void Xor(unsigned char* data, int dlen, unsigned char* key, int klen) {\n"
    "    for (int i = 0; i < dlen; i++) data[i] ^= key[i %% klen];\n"
    "}\n";
