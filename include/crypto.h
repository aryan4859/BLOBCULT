#pragma once
#include "utils.h"

/* SSE2 is guaranteed on x64 and present on virtually every 32-bit CPU since
 * 2001; the scalar path remains for toolchains/CPUs without it. GCC builds
 * without -msse2 (e.g. 32-bit MinGW) still get the vector kernel through a
 * target-attributed function, guarded by a runtime CPU check. */
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define XOR_HAVE_SSE2 1
#elif defined(__GNUC__) && (defined(__i386__) || defined(__x86_64__))
#include <emmintrin.h>
#define XOR_SSE2_RUNTIME 1
#endif

/* Key transform (inverse of DecryptKey in main.c):
 *   Encrypted[i] = (Original[i] + i) ^ KeyByte
 *   Original[i]  = (Encrypted[i] ^ KeyByte) - i
 * Original[0] is forced to HintByte so the loader brute-forces KeyByte from
 * Encrypted[0]. Random key material comes from Windows CNG (BCryptGenRandom),
 * though the payload transform itself is still XOR, not cryptography. */

/* Fill a buffer with cryptographically secure random bytes.
 * Returns FALSE on failure; callers must not fall back to rand(). */
#ifdef _WIN32
/* Windows CNG entry point, resolved dynamically so the project builds even
 * with toolchains that ship no bcrypt.h / import library (e.g. MinGW.org). */
typedef LONG (WINAPI *PFN_BCryptGenRandom)(PVOID, PUCHAR, ULONG, ULONG);
#define BLOBCULT_BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002UL

static BOOL FillRandomBytes(PVOID OutBuffer, SIZE_T Length) {
    static PFN_BCryptGenRandom pBCryptGenRandom = NULL;
    static BOOL LookupDone = FALSE;

    if (!LookupDone) {
        HMODULE hBcrypt = LoadLibraryA("bcrypt.dll");
        if (hBcrypt) {
            pBCryptGenRandom = (PFN_BCryptGenRandom)(void*)GetProcAddress(hBcrypt, "BCryptGenRandom");
        }
        LookupDone = TRUE;
    }
    if (!pBCryptGenRandom) { return FALSE; }

    PBYTE Cursor = (PBYTE)OutBuffer;
    while (Length > 0) {
        ULONG Chunk = (Length > (SIZE_T)0xFFFFFFFFUL) ? 0xFFFFFFFFUL : (ULONG)Length;
        if (pBCryptGenRandom(NULL, Cursor, Chunk, BLOBCULT_BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return FALSE;                       /* STATUS_SUCCESS == 0 */
        }
        Cursor += Chunk;
        Length -= Chunk;
    }
    return TRUE;
}
#else
/* POSIX: the kernel CSPRNG via getrandom(2). Short reads (the urandom source
 * caps a call at 256 bytes) and EINTR are expected, so loop. No fallback to
 * rand() on failure -- same contract as the Windows path. */
#include <sys/random.h>

static BOOL FillRandomBytes(PVOID OutBuffer, SIZE_T Length) {
    PBYTE Cursor = (PBYTE)OutBuffer;
    while (Length > 0) {
        ssize_t n = getrandom(Cursor, Length, 0);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            return FALSE;
        }
        Cursor += n;
        Length -= (SIZE_T)n;
    }
    return TRUE;
}
#endif

/* Scalar repeating-key XOR: walks the key in blocks so the hot loop has no
 * per-byte modulo (integer division). Also the fallback without SSE2. */
static void XorScalar(PBYTE data, SIZE_T dataLen, PBYTE key, SIZE_T keyLen) {
    for (SIZE_T offset = 0; offset < dataLen; ) {
        SIZE_T block = dataLen - offset;
        if (block > keyLen) { block = keyLen; }
        for (SIZE_T i = 0; i < block; i++) { data[offset + i] ^= key[i]; }
        offset += block;
    }
}

/* Vector kernel. Expands the key into a stream of length lcm(keyLen, 16), so
 * every 16-byte load stays in phase with the repeating key and in bounds.
 * Returns FALSE if the temporary stream could not be allocated. */
#if defined(XOR_HAVE_SSE2) || defined(XOR_SSE2_RUNTIME)
#ifdef XOR_SSE2_RUNTIME
__attribute__((target("sse2")))
#endif
static BOOL XorSse2(PBYTE data, SIZE_T dataLen, PBYTE key, SIZE_T keyLen) {
    SIZE_T a = keyLen, b = 16;
    while (b) { SIZE_T t = a % b; a = b; b = t; }       /* a = gcd(keyLen, 16) */
    SIZE_T period = (keyLen / a) * 16;                  /* lcm, multiple of 16 */

    PBYTE stream = (PBYTE)malloc(period);
    if (!stream) { return FALSE; }
    for (SIZE_T i = 0; i < period; i++) { stream[i] = key[i % keyLen]; }

    SIZE_T pos = 0, kpos = 0;
    for (; pos + 16 <= dataLen; pos += 16) {
        __m128i Data = _mm_loadu_si128((const __m128i*)(data + pos));
        __m128i Key  = _mm_loadu_si128((const __m128i*)(stream + kpos));
        _mm_storeu_si128((__m128i*)(data + pos), _mm_xor_si128(Data, Key));
        kpos += 16;
        if (kpos == period) { kpos = 0; }
    }
    for (; pos < dataLen; pos++) { data[pos] ^= key[pos % keyLen]; }

    free(stream);
    return TRUE;
}
#endif

/* Repeating-key XOR over data, in place (shellcode body). Picks the SSE2 kernel
 * when the CPU supports it, otherwise the scalar block walk. */
static void Xor(PBYTE data, SIZE_T dataLen, PBYTE key, SIZE_T keyLen) {
    if (!keyLen) { return; }

#if defined(XOR_HAVE_SSE2) || defined(XOR_SSE2_RUNTIME)
    if (keyLen <= 4096 && dataLen >= 16
#ifdef XOR_SSE2_RUNTIME
#ifdef _WIN32
        && IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE)
#else
        && __builtin_cpu_supports("sse2")
#endif
#endif
    ) {
        if (XorSse2(data, dataLen, key, keyLen)) { return; }
    }
#endif

    XorScalar(data, dataLen, key, keyLen);
}

/* Generate a random plaintext key (Original[0]=HintByte) and its encrypted form.
 * *EncryptedKey is allocated here; *OriginalKey must already be allocated.
 * Returns FALSE on allocation or CSPRNG failure. */
static BOOL CreateEncryptedKey(BYTE HintByte, SIZE_T KeySize, PBYTE* EncryptedKey, PBYTE* OriginalKey) {
    *EncryptedKey = (PBYTE)malloc(KeySize);
    if (!*EncryptedKey || !*OriginalKey) { return FALSE; }

    BYTE KeyByte = 0;
    if (!FillRandomBytes(&KeyByte, 1)) {
        free(*EncryptedKey); *EncryptedKey = NULL; return FALSE;
    }
    (*OriginalKey)[0] = HintByte;
    if (KeySize > 1 && !FillRandomBytes(*OriginalKey + 1, KeySize - 1)) {
        free(*EncryptedKey); *EncryptedKey = NULL; return FALSE;
    }
    for (SIZE_T i = 0; i < KeySize; i++) {
        (*EncryptedKey)[i] = (BYTE)(((*OriginalKey)[i] + i) ^ KeyByte);
    }
    return TRUE;
}

/* Encrypt a user-supplied key. Returns an allocated buffer (caller frees) and
 * writes the random XOR byte to *KeyByte. HintByte for the loader is key[0].
 * Returns NULL on allocation or CSPRNG failure. */
static PBYTE EncryptKey(CHAR* key, SIZE_T keyLen, BYTE* KeyByte) {
    PBYTE enc = (PBYTE)malloc(keyLen);
    if (!enc) { return NULL; }
    BYTE kb = 0;
    if (!FillRandomBytes(&kb, 1)) { free(enc); return NULL; }
    for (SIZE_T i = 0; i < keyLen; i++) { enc[i] = (BYTE)(((BYTE)key[i] + i) ^ kb); }
    *KeyByte = kb;
    return enc;
}