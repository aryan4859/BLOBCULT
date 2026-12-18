#include "include/io.h"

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
