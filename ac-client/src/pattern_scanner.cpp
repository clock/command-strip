#include "pattern_scanner.hpp"
#include <Psapi.h>

#pragma comment(lib, "psapi.lib")

namespace Loader {

bool PatternScanner::ParsePattern(const char* pattern, std::vector<uint8_t>& bytes, std::string& mask) {
    bytes.clear();
    mask.clear();

    const char* p = pattern;
    while (*p) {
        // Skip whitespace
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;

        if (*p == '?') {
            // Wildcard
            bytes.push_back(0);
            mask += '?';
            p++;
            if (*p == '?') p++;  // Handle "??"
        } else {
            // Hex byte
            char hex[3] = { p[0], p[1], 0 };
            bytes.push_back(static_cast<uint8_t>(strtoul(hex, nullptr, 16)));
            mask += 'x';
            p += 2;
        }
    }

    return !bytes.empty();
}

bool PatternScanner::GetModuleInfo(HMODULE module, uintptr_t& base, size_t& size) {
    MODULEINFO info = {};
    if (!GetModuleInformation(GetCurrentProcess(), module, &info, sizeof(info))) {
        return false;
    }
    base = reinterpret_cast<uintptr_t>(info.lpBaseOfDll);
    size = info.SizeOfImage;
    return true;
}

uintptr_t PatternScanner::FindPattern(uintptr_t start, size_t size, const char* pattern) {
    std::vector<uint8_t> bytes;
    std::string mask;

    if (!ParsePattern(pattern, bytes, mask)) {
        return 0;
    }

    const uint8_t* data = reinterpret_cast<const uint8_t*>(start);
    const size_t patternLen = bytes.size();

    for (size_t i = 0; i <= size - patternLen; ++i) {
        bool found = true;
        for (size_t j = 0; j < patternLen; ++j) {
            if (mask[j] == 'x' && data[i + j] != bytes[j]) {
                found = false;
                break;
            }
        }
        if (found) {
            return start + i;
        }
    }

    return 0;
}

uintptr_t PatternScanner::FindPattern(HMODULE module, const char* pattern) {
    uintptr_t base = 0;
    size_t size = 0;

    if (!GetModuleInfo(module, base, size)) {
        return 0;
    }

    return FindPattern(base, size, pattern);
}

HMODULE PatternScanner::WaitForModule(const char* moduleName, DWORD timeoutMs) {
    DWORD startTime = GetTickCount();

    while (GetTickCount() - startTime < timeoutMs) {
        HMODULE module = GetModuleHandleA(moduleName);
        if (module) {
            return module;
        }
        Sleep(10);
    }

    return nullptr;
}

uintptr_t PatternScanner::GetExport(HMODULE module, const char* exportName) {
    return reinterpret_cast<uintptr_t>(GetProcAddress(module, exportName));
}

} // namespace Loader
