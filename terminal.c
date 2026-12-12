#include "include/terminal.h"

/* Print a buffer as a C byte array, ready to paste into a loader. */
VOID PrintHexArray(PBYTE pShellcode, SIZE_T ShellcodeSize, char* VariableName) {
    printf("\nunsigned char %s[%zu] = {", VariableName, ShellcodeSize);
    for (SIZE_T i = 0; i < ShellcodeSize; i++) {
        if (i % 16 == 0) { printf("\n\t"); }
        printf("0x%0.2X", pShellcode[i]);
        if (i + 1 != ShellcodeSize) { printf(", "); }
    }
    printf("\n};\n");
}

/* Print a buffer as a PowerShell byte array ([Byte[]] $buf = 0x..,0x..). */
VOID PrintShellcodePowerShell(PBYTE pShellcode, SIZE_T ShellcodeSize) {
    printf("\n[Byte[]] $buf = ");
    for (SIZE_T i = 0; i < ShellcodeSize; i++) {
        printf("0x%0.2X", pShellcode[i]);
        if (i + 1 != ShellcodeSize) { printf(","); }
    }
    printf("\n");
}
