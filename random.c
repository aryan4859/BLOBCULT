#include "include/random.h"

#ifdef _WIN32

/* BCryptGenRandom lives in bcrypt.dll (Vista+). Resolve it dynamically so the
 * MinGW build needs neither bcrypt.h nor an extra import library. */
typedef LONG (WINAPI *BCryptGenRandomFn)(PVOID, unsigned char*, ULONG, ULONG);
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002UL

BOOL FillRandomBytes(PVOID Buffer, SIZE_T Length) {
    static BCryptGenRandomFn GenRandom = NULL;
    static BOOL Resolved = FALSE;

    if (!Resolved) {
        HMODULE Bcrypt = LoadLibraryA("bcrypt.dll");
        if (Bcrypt) {
            GenRandom = (BCryptGenRandomFn)(void*)GetProcAddress(Bcrypt, "BCryptGenRandom");
        }
        Resolved = TRUE;
    }
    if (!GenRandom) {
        error("BCryptGenRandom is unavailable");
        return FALSE;
    }

    PBYTE Out = (PBYTE)Buffer;
    while (Length > 0) {
        ULONG Chunk = (Length > 0xFFFFFFFFUL) ? 0xFFFFFFFFUL : (ULONG)Length;
        if (GenRandom(NULL, Out, Chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            error("BCryptGenRandom failed");
            return FALSE;
        }
        Out += Chunk;
        Length -= Chunk;
    }
    return TRUE;
}

#else /* POSIX */

#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

BOOL FillRandomBytes(PVOID Buffer, SIZE_T Length) {
    PBYTE Out = (PBYTE)Buffer;
    SIZE_T Got = 0;

    if (Length == 0) { return TRUE; }

#ifdef SYS_getrandom
    /* getrandom(2) is the direct Linux mapping. It blocks only until the
     * kernel CSPRNG is seeded, then never fails for normal requests. */
    while (Got < Length) {
        long n = syscall(SYS_getrandom, Out + Got, Length - Got, 0);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            break;                       /* ENOSYS / seccomp: fall back below */
        }
        if (n == 0) { break; }
        Got += (SIZE_T)n;
    }
    if (Got == Length) { return TRUE; }
#endif

    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) { apierror("open(/dev/urandom)"); return FALSE; }

    while (Got < Length) {
        ssize_t n = read(fd, Out + Got, Length - Got);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            apierror("read(/dev/urandom)");
            close(fd);
            return FALSE;
        }
        if (n == 0) {
            error("short read from /dev/urandom");
            close(fd);
            return FALSE;
        }
        Got += (SIZE_T)n;
    }

    close(fd);
    return TRUE;
}

#endif
