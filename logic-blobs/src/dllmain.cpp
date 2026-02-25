#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Custom CRT-like functions if needed (none for empty main)
// but linker might complain if we use ANY struct that implicitly calls memset/memcpy.
// Usually safe to define them just in case.

extern "C" void* memset(void* dest, int c, size_t count) {
    char* bytes = (char*)dest;
    while (count--) {
        *bytes++ = (char)c;
    }
    return dest;
}

extern "C" void* memcpy(void* dest, const void* src, size_t count) {
    char* dest8 = (char*)dest;
    const char* src8 = (const char*)src;
    while (count--) {
        *dest8++ = *src8++;
    }
    return dest;
}

// Minimal logic
// Prevent immediate thread exit if intended to run as a service/worker
// But for "empty", we just do nothing and return.
extern "C" __declspec(dllexport) void EntryPoint(LPVOID lpParam) {
    // Empty
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    return TRUE;
}
