#pragma once
#include "utils.h"

/* Key transform (inverse of DecryptKey in main.c):
 *   Encrypted[i] = (Original[i] + i) ^ KeyByte
 *   Original[i]  = (Encrypted[i] ^ KeyByte) - i
 * Original[0] is forced to HintByte so the loader brute-forces KeyByte from
 * Encrypted[0]. XOR is not cryptography. Lab use only. */

/* Repeating-key XOR over data, in place (shellcode body). Walks the key in
 * blocks so the hot loop has no per-byte modulo (integer division). */
static void Xor(PBYTE data, SIZE_T dataLen, PBYTE key, SIZE_T keyLen) {
    if (!keyLen) { return; }
    for (SIZE_T offset = 0; offset < dataLen; ) {
        SIZE_T block = dataLen - offset;
        if (block > keyLen) { block = keyLen; }
        for (SIZE_T i = 0; i < block; i++) { data[offset + i] ^= key[i]; }
        offset += block;
    }
}

/* Generate a random plaintext key (Original[0]=HintByte) and its encrypted form.
 * *EncryptedKey is allocated here; *OriginalKey must already be allocated. */
static void CreateEncryptedKey(BYTE HintByte, SIZE_T KeySize, PBYTE* EncryptedKey, PBYTE* OriginalKey) {
    *EncryptedKey = (PBYTE)malloc(KeySize);
    if (!*EncryptedKey || !*OriginalKey) { return; }

    BYTE KeyByte = (BYTE)(rand() & 0xFF);
    (*OriginalKey)[0] = HintByte;
    for (SIZE_T i = 1; i < KeySize; i++) { (*OriginalKey)[i] = (BYTE)(rand() & 0xFF); }
    for (SIZE_T i = 0; i < KeySize; i++) {
        (*EncryptedKey)[i] = (BYTE)(((*OriginalKey)[i] + i) ^ KeyByte);
    }
}

/* Encrypt a user-supplied key. Returns an allocated buffer (caller frees) and
 * writes the random XOR byte to *KeyByte. HintByte for the loader is key[0]. */
static PBYTE EncryptKey(CHAR* key, SIZE_T keyLen, BYTE* KeyByte) {
    PBYTE enc = (PBYTE)malloc(keyLen);
    if (!enc) { return NULL; }
    BYTE kb = (BYTE)(rand() & 0xFF);
    for (SIZE_T i = 0; i < keyLen; i++) { enc[i] = (BYTE)(((BYTE)key[i] + i) ^ kb); }
    *KeyByte = kb;
    return enc;
}