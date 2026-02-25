#include "hooks.hpp"
#include "pattern_scanner.hpp"
#include <MinHook.h>
#include <cstdio>

// Forward declare console state from dllmain
#ifdef _DEBUG
extern bool g_consoleAttached;
#endif

// Logging helper
static void HookLog(const char* message) {
#ifdef _DEBUG
    extern bool g_consoleAttached;
    if (g_consoleAttached) {
        printf("%s", message);
    } else {
        OutputDebugStringA(message);
    }
#else
    OutputDebugStringA(message);
#endif
}

namespace Loader {
namespace Hooks {

// ============================================================================
// Hook State
// ============================================================================

static bool g_initialized = false;
static HMODULE g_engineModule = nullptr;

// ============================================================================
// Host_AllowLoadModule Hook
// Signature: bool Host_AllowLoadModule(const char* pModuleName, const char* pPath, bool bAllowUnknown)
// This function checks if a module (like client.dll) is signed/allowed
// We hook it to always return true for our modified binaries
// ============================================================================

typedef bool(__cdecl* Host_AllowLoadModule_t)(const char* pModuleName, const char* pPath, bool bAllowUnknown);
static Host_AllowLoadModule_t g_originalHostAllowLoadModule = nullptr;

bool __cdecl Hook_HostAllowLoadModule(const char* pModuleName, const char* pPath, bool bAllowUnknown) {
    // Always allow loading - bypass signature check
    // This prevents Host_DisallowSecureServers() from being called

    // Log what's being loaded (debug only)
#ifdef _DEBUG
    if (pModuleName) {
        HookLog("[CommandStrip] Host_AllowLoadModule: ");
        HookLog(pModuleName);
        HookLog(" -> ALLOWED\n");
    }
#endif

    // Return true to indicate module is valid
    // Original function would check CEG signature and return false for modified binaries
    return true;
}

bool HookHostAllowLoadModule() {
    if (!g_engineModule) {
        HookLog("[CommandStrip] Engine module not loaded\n");
        return false;
    }

    // Try to find Host_AllowLoadModule by signature
    uintptr_t funcAddr = PatternScanner::FindPattern(g_engineModule, Signatures::HOST_ALLOW_LOAD_MODULE);

    if (!funcAddr) {
        // Try alternative signature
        funcAddr = PatternScanner::FindPattern(g_engineModule, Signatures::HOST_ALLOW_LOAD_MODULE_ALT);

        if (funcAddr) {
            // Alternative signature is a CALL instruction, resolve the target
            int32_t offset = *reinterpret_cast<int32_t*>(funcAddr + 1);
            funcAddr = funcAddr + 5 + offset;
        }
    }

    if (!funcAddr) {
        HookLog("[CommandStrip] Failed to find Host_AllowLoadModule\n");
        // Not critical - the game will still load, just mark as insecure
        return false;
    }

    HookLog("[CommandStrip] Found Host_AllowLoadModule\n");

    // Create hook
    MH_STATUS status = MH_CreateHook(
        reinterpret_cast<LPVOID>(funcAddr),
        reinterpret_cast<LPVOID>(&Hook_HostAllowLoadModule),
        reinterpret_cast<LPVOID*>(&g_originalHostAllowLoadModule)
    );

    if (status != MH_OK) {
        HookLog("[CommandStrip] Failed to create Host_AllowLoadModule hook\n");
        return false;
    }

    // Enable hook
    status = MH_EnableHook(reinterpret_cast<LPVOID>(funcAddr));
    if (status != MH_OK) {
        HookLog("[CommandStrip] Failed to enable Host_AllowLoadModule hook\n");
        return false;
    }

    HookLog("[CommandStrip] Host_AllowLoadModule hooked successfully\n");
    return true;
}

// ============================================================================
// Optional: File System Integrity Check Hook
// Some versions check file hashes on load
// ============================================================================

bool HookFileSystemCheck() {
    // TODO: Implement if needed for your version
    // This would hook CBaseFileSystem::CheckCachedFileHash or similar
    return true;
}

// ============================================================================
// Main Hook Initialization
// ============================================================================

bool Initialize() {
    if (g_initialized) {
        return true;
    }

    HookLog("[CommandStrip] Initializing hooks...\n");

    // Initialize MinHook
    MH_STATUS status = MH_Initialize();
    if (status != MH_OK && status != MH_ERROR_ALREADY_INITIALIZED) {
        HookLog("[CommandStrip] Failed to initialize MinHook\n");
        return false;
    }

    // Wait for engine.dll to be loaded
    g_engineModule = PatternScanner::WaitForModule("engine.dll", 30000);
    if (!g_engineModule) {
        HookLog("[CommandStrip] Timeout waiting for engine.dll\n");
        return false;
    }

    HookLog("[CommandStrip] engine.dll loaded\n");

    // Install hooks
    HookHostAllowLoadModule();
    HookFileSystemCheck();

    g_initialized = true;
    HookLog("[CommandStrip] Hooks initialized\n");
    return true;
}

void Shutdown() {
    if (!g_initialized) {
        return;
    }

    HookLog("[CommandStrip] Shutting down hooks...\n");

    // Disable all hooks and uninitialize MinHook
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();

    g_initialized = false;
    g_engineModule = nullptr;
    g_originalHostAllowLoadModule = nullptr;
}

bool IsInitialized() {
    return g_initialized;
}

} // namespace Hooks
} // namespace Loader
