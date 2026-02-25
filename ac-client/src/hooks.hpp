#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>

namespace Loader {
namespace Hooks {

// Initialize all hooks
// Call this after engine.dll is loaded
bool Initialize();

// Cleanup all hooks
void Shutdown();

// Hook status
bool IsInitialized();

// Individual hook controls
bool HookHostAllowLoadModule();
bool HookFileSystemCheck();  // Optional: bypass filesystem integrity checks

} // namespace Hooks
} // namespace Loader
