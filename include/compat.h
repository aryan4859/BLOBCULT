/* BLOBCULT - minimal Win32 type/constant shim for POSIX builds. Lab use only.
 *
 * Just enough of <windows.h> for the portable code (XOR core, arg parsing, hex
 * dump) to compile on Linux. The actual platform calls - file I/O, the CSPRNG,
 * and the W^X loader - are #ifdef'd in their own translation units against the
 * real POSIX APIs, NOT emulated here. This header only supplies the spellings
 * the shared code leans on (BYTE, DWORD, BOOL, ...) so those lines stay
 * unchanged across platforms. */
#pragma once
#ifndef _WIN32

#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <string.h>

typedef uint8_t      BYTE;
typedef uint8_t     *PBYTE;
typedef char         CHAR;
typedef int          INT;
typedef int          BOOL;
typedef void         VOID;
typedef void        *PVOID;
typedef void        *LPVOID;
typedef const void  *LPCVOID;
typedef const char  *LPCSTR;
typedef uint32_t     DWORD;
typedef size_t       SIZE_T;

#ifndef TRUE
#define TRUE  1
#endif
#ifndef FALSE
#define FALSE 0
#endif

/* Upper bound the portable I/O size checks compare against; kept identical to
 * the Windows build so the documented "max bytes in one call" limit matches. */
#ifndef MAXDWORD
#define MAXDWORD 0xFFFFFFFFUL
#endif

#endif /* !_WIN32 */
