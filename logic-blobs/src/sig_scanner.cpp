#include <windows.h>

// NO CRT dependencies allowed
// /NODEFAULTLIB

extern "C" {
    // Blob Entry Point
    __declspec(dllexport) void sig_scanner_entry() {
        // TODO: Scan memory for cheat signatures
        // TODO: Report findings to server
    }
}
