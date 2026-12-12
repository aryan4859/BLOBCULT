/* BLOBCULT — common includes & types (red-team teaching lab). Lab use only. */
#pragma once

/* Must precede any system header. Windows 7+ so GetTickCount64 is declared;
 * MinGW ANSI stdio so C99 %zu / %lld work on the old msvcrt runtime. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef __USE_MINGW_ANSI_STDIO
#define __USE_MINGW_ANSI_STDIO 1
#endif

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* Logging macros, shared by every translation unit via this header. */
#define apierror(api)   printf("[Error] - " api " failed with error: %lu\n", GetLastError())
#define error(msg, ...) printf("[Error] - " msg "\n", ##__VA_ARGS__)
#define info(msg, ...)  printf("[Info] - " msg "\n", ##__VA_ARGS__)
