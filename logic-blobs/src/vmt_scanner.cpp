#include <windows.h>

// NO CRT dependencies allowed
// /NODEFAULTLIB

extern "C" {
    // Blob Entry Point
    __declspec(dllexport) void vmt_scanner_entry() {
        // TODO: Scan memory for cheat signaturesses
        // TODO: Report mismatches to server
    }

    // Helper to get module handle without GetModuleHandle (if needed, or pass via context)
}
