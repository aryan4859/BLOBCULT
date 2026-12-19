#pragma once
#include "utils.h"

/* Fill Buffer with cryptographically secure random bytes.
 * Windows: BCryptGenRandom (loaded dynamically from bcrypt.dll).
 * Linux:   getrandom(2), with /dev/urandom as a fallback.
 * Returns TRUE on success. Lab use only. */
BOOL FillRandomBytes(PVOID Buffer, SIZE_T Length);
