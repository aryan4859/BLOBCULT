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

/* Logging macros, shared by every translation unit via this header. */
#ifdef _WIN32
#define apierror(api)   printf("[Error] - " api " failed with error: %lu\n", GetLastError())
#else
#define apierror(api)   printf("[Error] - " api " failed: %s\n", strerror(errno))
#endif
#define error(msg, ...) printf("[Error] - " msg "\n", ##__VA_ARGS__)
#define info(msg, ...)  printf("[Info] - " msg "\n", ##__VA_ARGS__)
