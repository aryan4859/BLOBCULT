#include "include/terminal.h"

/* Hex digits indexed by nibble. Formatting bytes by hand avoids one printf
 * format-parse per byte, which dominated runtime when dumping large payloads. */
static const char HexDigits[] = "0123456789ABCDEF";

/* Append "0xNN" at Buf[Len]; return the new length. */
static SIZE_T AppendHexByte(char* Buf, SIZE_T Len, BYTE Value) {
    Buf[Len++] = '0';
    Buf[Len++] = 'x';
    Buf[Len++] = HexDigits[Value >> 4];
    Buf[Len++] = HexDigits[Value & 0x0F];
    return Len;
}

/* Print a buffer as a C byte array, ready to paste into a loader. */
VOID PrintHexArray(PBYTE pShellcode, SIZE_T ShellcodeSize, char* VariableName) {
    enum { BYTES_PER_ROW = 16, ROWS_PER_CHUNK = 32 };
    /* Worst case per row: 16 * "0xNN, " plus "\n\t". */
    char Chunk[ROWS_PER_CHUNK * (BYTES_PER_ROW * 6 + 2)];
    SIZE_T RowCount = (ShellcodeSize + BYTES_PER_ROW - 1) / BYTES_PER_ROW;

    printf("\nunsigned char %s[%zu] = {", VariableName, ShellcodeSize);

    /* Format whole rows into a chunk, then hand the chunk to stdio once. */
    for (SIZE_T Row = 0; Row < RowCount; Row += ROWS_PER_CHUNK) {
        SIZE_T RowsHere = RowCount - Row;
        if (RowsHere > ROWS_PER_CHUNK) { RowsHere = ROWS_PER_CHUNK; }

        SIZE_T Len = 0;
        for (SIZE_T r = 0; r < RowsHere; r++) {
            SIZE_T i = (Row + r) * BYTES_PER_ROW;
            SIZE_T RowEnd = i + BYTES_PER_ROW;
            if (RowEnd > ShellcodeSize) { RowEnd = ShellcodeSize; }

            Chunk[Len++] = '\n';
            Chunk[Len++] = '\t';
            for (SIZE_T j = i; j < RowEnd; j++) {
                Len = AppendHexByte(Chunk, Len, pShellcode[j]);
                if (j + 1 != ShellcodeSize) {
                    Chunk[Len++] = ',';
                    Chunk[Len++] = ' ';
                }
            }
        }
        fwrite(Chunk, 1, Len, stdout);
    }

    printf("\n};\n");
}

/* Print a buffer as a PowerShell byte array ([Byte[]] $buf = 0x..,0x..). */
VOID PrintShellcodePowerShell(PBYTE pShellcode, SIZE_T ShellcodeSize) {
    enum { BYTES_PER_CHUNK = 256 };
    char Chunk[BYTES_PER_CHUNK * 5];        /* "0xNN," per byte */

    printf("\n[Byte[]] $buf = ");

    for (SIZE_T i = 0; i < ShellcodeSize; i += BYTES_PER_CHUNK) {
        SIZE_T ChunkEnd = i + BYTES_PER_CHUNK;
        if (ChunkEnd > ShellcodeSize) { ChunkEnd = ShellcodeSize; }

        SIZE_T Len = 0;
        for (SIZE_T j = i; j < ChunkEnd; j++) {
            Len = AppendHexByte(Chunk, Len, pShellcode[j]);
            if (j + 1 != ShellcodeSize) { Chunk[Len++] = ','; }
        }
        fwrite(Chunk, 1, Len, stdout);
    }

    printf("\n");
}
