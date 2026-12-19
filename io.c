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

#else /* POSIX */

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

/* Read an entire regular file into a heap buffer via POSIX read(2).
 * posix_fadvise(POSIX_FADV_SEQUENTIAL) is the Linux analogue of
 * FILE_FLAG_SEQUENTIAL_SCAN. Returns the buffer (caller frees) or NULL. */
LPVOID ReadFileContents(LPCSTR lpFilePath, SIZE_T* OutContentSize) {
    int fd = open(lpFilePath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { apierror("open"); return NULL; }

    (void)posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);

    struct stat st;
    if (fstat(fd, &st) != 0) { apierror("fstat"); close(fd); return NULL; }
    if (!S_ISREG(st.st_mode)) {
        error("%s is not a regular file", lpFilePath); close(fd); return NULL;
    }
    if (st.st_size == 0) {
        error("%s is empty", lpFilePath); close(fd); return NULL;
    }
    if (st.st_size < 0 || (uintmax_t)st.st_size > (uintmax_t)SIZE_MAX) {
        error("%s is too large for this reader", lpFilePath); close(fd); return NULL;
    }

    SIZE_T Size = (SIZE_T)st.st_size;
    LPVOID Buffer = malloc(Size);
    if (!Buffer) {
        error("Out of memory reading %s (%zu bytes)", lpFilePath, Size);
        close(fd); return NULL;
    }

    SIZE_T Total = 0;
    while (Total < Size) {
        ssize_t n = read(fd, (PBYTE)Buffer + Total, Size - Total);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            apierror("read"); free(Buffer); close(fd); return NULL;
        }
        if (n == 0) { break; }
        Total += (SIZE_T)n;
    }
    if (Total != Size) {
        error("Short read from %s (%zu of %zu bytes)", lpFilePath, Total, Size);
        free(Buffer); close(fd); return NULL;
    }

    close(fd);
    *OutContentSize = Size;
    return Buffer;
}

/* Write a buffer to a file (overwriting any existing file). Returns TRUE on success. */
BOOL WriteFileContents(LPCSTR lpFilePath, LPCVOID FileContents, SIZE_T SizeOfContents) {
    int fd = open(lpFilePath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) { apierror("open"); return FALSE; }

    const PBYTE Out = (const PBYTE)FileContents;
    SIZE_T Total = 0;
    while (Total < SizeOfContents) {
        ssize_t n = write(fd, Out + Total, SizeOfContents - Total);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            apierror("write"); close(fd); return FALSE;
        }
        Total += (SIZE_T)n;
    }

    if (close(fd) != 0) { apierror("close"); return FALSE; }
    return TRUE;
}

#endif
