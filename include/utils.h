/* BLOBCULT — common includes & types (red-team teaching lab). Lab use only. */
#pragma once

#ifdef _WIN32
/* Must precede any system header. Windows 7+ so GetTickCount64 is declared;
 * MinGW ANSI stdio so C99 %zu / %lld work on the old msvcrt runtime. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef __USE_MINGW_ANSI_STDIO
#define __USE_MINGW_ANSI_STDIO 1
#endif

#include <windows.h>
#else
/* Linux/POSIX. _GNU_SOURCE gives MAP_ANONYMOUS, O_CLOEXEC, posix_fadvise,
 * and the getrandom syscall number; _FILE_OFFSET_BITS=64 keeps off_t 64-bit. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <errno.h>

/* Minimal Win32 type vocabulary so the shared code stays readable. */
typedef int BOOL;
#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif

typedef uint8_t BYTE;
typedef BYTE* PBYTE;
typedef void VOID;
typedef void* PVOID;
typedef void* LPVOID;
typedef const void* LPCVOID;
typedef const char* LPCSTR;
typedef char CHAR;
typedef uint32_t DWORD;
typedef size_t SIZE_T;
typedef void* HANDLE;
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* Process exit codes (stdout carries only generated data; see README). */
#define BLOBCULT_EXIT_OK       0
#define BLOBCULT_EXIT_USAGE    1
#define BLOBCULT_EXIT_IO       2
#define BLOBCULT_EXIT_RUNTIME  3

/* Logging macros, shared by every translation unit via this header.
 * Diagnostics go to stderr so stdout holds only emitted code/byte arrays.
 * Flush buffered stdout first to keep chronological order when streams merge;
 * apierror captures the platform's last error before any library call can
 * clobber it (GetLastError / errno). */
#ifdef _WIN32
#define apierror(api) do { \
    DWORD BlobcultLastError = GetLastError(); \
    fflush(stdout); \
    fprintf(stderr, "[Error] - " api " failed with error: %lu\n", BlobcultLastError); \
} while (0)
#else
#define apierror(api) do { \
    int BlobcultLastError = errno; \
    fflush(stdout); \
    fprintf(stderr, "[Error] - " api " failed with error: %s\n", strerror(BlobcultLastError)); \
} while (0)
#endif
#define error(msg, ...) do { \
    fflush(stdout); \
    fprintf(stderr, "[Error] - " msg "\n", ##__VA_ARGS__); \
} while (0)
#define info(msg, ...) do { \
    fflush(stdout); \
    fprintf(stderr, "[Info] - " msg "\n", ##__VA_ARGS__); \
} while (0)
