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
#include "compat.h"             /* Win32 type/constant shim for POSIX builds */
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
 * apierror captures GetLastError() before any library call can clobber it. */
#ifdef _WIN32
#define apierror(api) do { \
    DWORD BlobcultLastError = GetLastError(); \
    fflush(stdout); \
    fprintf(stderr, "[Error] - " api " failed with error: %lu\n", BlobcultLastError); \
} while (0)
#else
#define apierror(api) do { \
    int BlobcultErrno = errno; \
    fflush(stdout); \
    fprintf(stderr, "[Error] - " api " failed: %s\n", strerror(BlobcultErrno)); \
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
