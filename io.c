#include "include/io.h"

#ifdef _WIN32

/* Read an entire file into a heap buffer via the Win32 file API.
 * Returns the buffer (caller frees) and sets *OutContentSize, or NULL on error. */
LPVOID ReadFileContents(LPCSTR lpFilePath, SIZE_T* OutContentSize) {
    HANDLE hFile = CreateFileA(lpFilePath, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (hFile == INVALID_HANDLE_VALUE) { apierror("CreateFileA"); return NULL; }

    LARGE_INTEGER FileSize = { 0 };
    if (!GetFileSizeEx(hFile, &FileSize)) {
        apierror("GetFileSizeEx"); CloseHandle(hFile); return NULL;
    }
    if (FileSize.QuadPart == 0) {
        error("%s is empty", lpFilePath); CloseHandle(hFile); return NULL;
    }
    if (FileSize.QuadPart > MAXDWORD) {
        error("%s is too large (%lld bytes); this reader handles up to %lu bytes",
              lpFilePath, (long long)FileSize.QuadPart, (unsigned long)MAXDWORD);
        CloseHandle(hFile); return NULL;
    }

    LPVOID Buffer = malloc((SIZE_T)FileSize.QuadPart);
    if (!Buffer) {
        error("Out of memory reading %s (%lld bytes)", lpFilePath, (long long)FileSize.QuadPart);
        CloseHandle(hFile); return NULL;
    }

    DWORD BytesRead = 0;
    if (!ReadFile(hFile, Buffer, (DWORD)FileSize.QuadPart, &BytesRead, NULL)) {
        apierror("ReadFile"); free(Buffer); CloseHandle(hFile); return NULL;
    }
    if (BytesRead != (DWORD)FileSize.QuadPart) {
        error("%s changed while reading: expected %lu bytes, got %lu",
              lpFilePath, (unsigned long)FileSize.QuadPart, (unsigned long)BytesRead);
        free(Buffer); CloseHandle(hFile); return NULL;
    }

    CloseHandle(hFile);
    *OutContentSize = (SIZE_T)FileSize.QuadPart;
    return Buffer;
}

/* Write a buffer to a file (overwriting any existing file). Returns TRUE on success. */
BOOL WriteFileContents(LPCSTR lpFilePath, LPCVOID FileContents, SIZE_T SizeOfContents) {
    if (SizeOfContents > MAXDWORD) {
        error("Refusing to write %zu bytes to %s; max %lu in one call",
              SizeOfContents, lpFilePath, (unsigned long)MAXDWORD);
        return FALSE;
    }

    HANDLE hFile = CreateFileA(lpFilePath, GENERIC_WRITE, 0, NULL,
                               CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (hFile == INVALID_HANDLE_VALUE) { apierror("CreateFileA"); return FALSE; }

    DWORD BytesWritten = 0;
    BOOL ok = TRUE;
    if (!WriteFile(hFile, FileContents, (DWORD)SizeOfContents, &BytesWritten, NULL)) {
        apierror("WriteFile"); ok = FALSE;
    } else if (BytesWritten != (DWORD)SizeOfContents) {
        error("Short write to %s: wrote %lu of %zu bytes",
              lpFilePath, (unsigned long)BytesWritten, SizeOfContents);
        ok = FALSE;
    }

    CloseHandle(hFile);
    return ok;
}

#else   /* ---- POSIX ---- */

#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

/* Read an entire file into a heap buffer via the POSIX file API.
 * Returns the buffer (caller frees) and sets *OutContentSize, or NULL on error.
 * The MAXDWORD cap is kept so the documented one-call size limit matches the
 * Windows build, not because POSIX requires it. */
LPVOID ReadFileContents(LPCSTR lpFilePath, SIZE_T* OutContentSize) {
    int fd = open(lpFilePath, O_RDONLY);
    if (fd < 0) { apierror("open"); return NULL; }

    struct stat st;
    if (fstat(fd, &st) != 0) { apierror("fstat"); close(fd); return NULL; }
    if (!S_ISREG(st.st_mode)) {
        error("%s is not a regular file", lpFilePath); close(fd); return NULL;
    }
    if (st.st_size == 0) {
        error("%s is empty", lpFilePath); close(fd); return NULL;
    }
    if ((uintmax_t)st.st_size > (uintmax_t)MAXDWORD) {
        error("%s is too large (%jd bytes); this reader handles up to %lu bytes",
              lpFilePath, (intmax_t)st.st_size, (unsigned long)MAXDWORD);
        close(fd); return NULL;
    }

    SIZE_T ContentSize = (SIZE_T)st.st_size;
    LPVOID Buffer = malloc(ContentSize);
    if (!Buffer) {
        error("Out of memory reading %s (%jd bytes)", lpFilePath, (intmax_t)st.st_size);
        close(fd); return NULL;
    }

    SIZE_T Offset = 0;
    while (Offset < ContentSize) {
        ssize_t n = read(fd, (char*)Buffer + Offset, ContentSize - Offset);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            apierror("read"); free(Buffer); close(fd); return NULL;
        }
        if (n == 0) {
            error("%s shrank while reading: expected %zu bytes", lpFilePath, ContentSize);
            free(Buffer); close(fd); return NULL;
        }
        Offset += (SIZE_T)n;
    }

    close(fd);
    *OutContentSize = ContentSize;
    return Buffer;
}

/* Write a buffer to a file (overwriting any existing file). Returns TRUE on success. */
BOOL WriteFileContents(LPCSTR lpFilePath, LPCVOID FileContents, SIZE_T SizeOfContents) {
    if (SizeOfContents > (SIZE_T)MAXDWORD) {
        error("Refusing to write %zu bytes to %s; max %lu in one call",
              SizeOfContents, lpFilePath, (unsigned long)MAXDWORD);
        return FALSE;
    }

    int fd = open(lpFilePath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { apierror("open"); return FALSE; }

    const char* Cursor = (const char*)FileContents;
    SIZE_T Offset = 0;
    BOOL ok = TRUE;
    while (Offset < SizeOfContents) {
        ssize_t n = write(fd, Cursor + Offset, SizeOfContents - Offset);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            apierror("write"); ok = FALSE; break;
        }
        Offset += (SIZE_T)n;
    }

    close(fd);
    return ok;
}

#endif
