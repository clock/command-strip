#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <vector>
#include <string>
#include <cstdint>

namespace Loader {

// Pattern scanning utilities for finding engine functions
class PatternScanner {
public:
    // Find a pattern in a module
    // Pattern format: "55 8B EC ?? ?? 8B" where ?? is wildcard
    static uintptr_t FindPattern(HMODULE module, const char* pattern);

    // Find pattern in specific memory range
    static uintptr_t FindPattern(uintptr_t start, size_t size, const char* pattern);

    // Get module base and size
    static bool GetModuleInfo(HMODULE module, uintptr_t& base, size_t& size);

    // Wait for a module to be loaded
    static HMODULE WaitForModule(const char* moduleName, DWORD timeoutMs = 30000);

    // Find exported function
    static uintptr_t GetExport(HMODULE module, const char* exportName);

private:
    // Parse pattern string to bytes and mask
    static bool ParsePattern(const char* pattern, std::vector<uint8_t>& bytes, std::string& mask);
};

// Known signatures for CS:GO functions
namespace Signatures {
    // Host_AllowLoadModule - checks module signatures
    // This is in engine.dll
    constexpr const char* HOST_ALLOW_LOAD_MODULE =
        "55 8B EC 81 EC ?? ?? ?? ?? 53 8B 5D 08";

    // Alternative signature if the above doesn't work
    constexpr const char* HOST_ALLOW_LOAD_MODULE_ALT =
        "E8 ?? ?? ?? ?? 84 C0 74 ?? 8B 45";
}

} // namespace Loader
