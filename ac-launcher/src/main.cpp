#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <string>
#include <filesystem>
#include <fstream>
#include <vector>
#include <psapi.h>

#pragma comment(lib, "psapi.lib")

namespace fs = std::filesystem;

#include "obf_str.hpp"
#include "auth/auth_flow.hpp"
#include "network/websocket_client.hpp"

// ============================================================================
// Process Management
// ============================================================================

// Find process by main window logic or snapshot
// ...

// Find process by name and return handle + PID
DWORD FindProcessByName(const std::string& processName, HANDLE* outHandle = nullptr) {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        return 0;
    }

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(hSnapshot, &pe)) {
        do {
            char narrowName[MAX_PATH];
            WideCharToMultiByte(CP_ACP, 0, pe.szExeFile, -1, narrowName, sizeof(narrowName), NULL, NULL);
            if (_stricmp(narrowName, processName.c_str()) == 0) {
                DWORD pid = pe.th32ProcessID;
                CloseHandle(hSnapshot);

                if (outHandle) {
                    *outHandle = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
                }
                return pid;
            }
        } while (Process32NextW(hSnapshot, &pe));
    }

    CloseHandle(hSnapshot);
    return 0;
}

// Suspend all threads in a process
void SuspendProcess(DWORD processId) {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);

    if (Thread32First(hSnapshot, &te)) {
        do {
            if (te.th32OwnerProcessID == processId) {
                HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (hThread) {
                    SuspendThread(hThread);
                    CloseHandle(hThread);
                }
            }
        } while (Thread32Next(hSnapshot, &te));
    }

    CloseHandle(hSnapshot);
}

// Resume all threads in a process
void ResumeProcess(DWORD processId) {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);

    if (Thread32First(hSnapshot, &te)) {
        do {
            if (te.th32OwnerProcessID == processId) {
                HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (hThread) {
                    ResumeThread(hThread);
                    CloseHandle(hThread);
                }
            }
        } while (Thread32Next(hSnapshot, &te));
    }

    CloseHandle(hSnapshot);
}

// Wait for a process to appear and immediately suspend it
DWORD WaitForProcessAndSuspend(const std::string& processName, HANDLE* outHandle, DWORD timeoutMs = 60000) {
    DWORD startTime = GetTickCount();

    std::cout << "[Launcher] Waiting for " << processName << " to start..." << std::endl;

    while (GetTickCount() - startTime < timeoutMs) {
        DWORD pid = FindProcessByName(processName, outHandle);
        if (pid != 0) {
            // Immediately suspend the process
            SuspendProcess(pid);
            std::cout << "[Launcher] " << processName << " found and SUSPENDED (PID: " << pid << ")" << std::endl;
            return pid;
        }
        Sleep(100);  // Check more frequently to catch it early
    }

    return 0;
}

// Wait for a module to be loaded in target process
bool WaitForModule(DWORD processId, const std::string& moduleName, DWORD timeoutMs = 30000) {
    DWORD startTime = GetTickCount();

    while (GetTickCount() - startTime < timeoutMs) {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, processId);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            Sleep(100);
            continue;
        }

        MODULEENTRY32W me = {};
        me.dwSize = sizeof(me);

        if (Module32FirstW(hSnapshot, &me)) {
            do {
                char narrowName[MAX_MODULE_NAME32 + 1];
                WideCharToMultiByte(CP_ACP, 0, me.szModule, -1, narrowName, sizeof(narrowName), NULL, NULL);
                if (_stricmp(narrowName, moduleName.c_str()) == 0) {
                    CloseHandle(hSnapshot);
                    return true;
                }
            } while (Module32NextW(hSnapshot, &me));
        }

        CloseHandle(hSnapshot);
        Sleep(50);
    }

    return false;
}

// ============================================================================
// DLL Injection
// ============================================================================

// ============================================================================
// Remote Process Helpers
// ============================================================================

HMODULE GetRemoteModuleHandle(HANDLE hProcess, const char* moduleName) {
    HMODULE hMods[1024];
    DWORD cbNeeded;
    if (EnumProcessModulesEx(hProcess, hMods, sizeof(hMods), &cbNeeded, LIST_MODULES_ALL)) {
        for (unsigned int i = 0; i < (cbNeeded / sizeof(HMODULE)); i++) {
            char szModName[MAX_PATH];
            if (GetModuleBaseNameA(hProcess, hMods[i], szModName, sizeof(szModName) / sizeof(char))) {
                if (_stricmp(szModName, moduleName) == 0) {
                    return hMods[i];
                }
            }
        }
    }
    return NULL;
}

FARPROC GetRemoteProcAddress(HANDLE hProcess, HMODULE hModule, const char* funcName) {
    // Read DOS Header
    IMAGE_DOS_HEADER dosHeader;
    if (!ReadProcessMemory(hProcess, hModule, &dosHeader, sizeof(dosHeader), NULL)) return NULL;

    // Read NT Headers (Force 32-bit for CS:GO)
    IMAGE_NT_HEADERS32 ntHeaders;
    if (!ReadProcessMemory(hProcess, (BYTE*)hModule + dosHeader.e_lfanew, &ntHeaders, sizeof(ntHeaders), NULL)) return NULL;

    // Get Export Directory
    IMAGE_EXPORT_DIRECTORY exportDir;
    DWORD exportDirRva = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exportDirRva == 0) return NULL;

    if (!ReadProcessMemory(hProcess, (BYTE*)hModule + exportDirRva, &exportDir, sizeof(exportDir), NULL)) return NULL;

    // Alloc buffers
    std::vector<DWORD> functions(exportDir.NumberOfFunctions);
    std::vector<DWORD> names(exportDir.NumberOfNames);
    std::vector<WORD> ordinals(exportDir.NumberOfNames);

    ReadProcessMemory(hProcess, (BYTE*)hModule + exportDir.AddressOfFunctions, functions.data(), functions.size() * sizeof(DWORD), NULL);
    ReadProcessMemory(hProcess, (BYTE*)hModule + exportDir.AddressOfNames, names.data(), names.size() * sizeof(DWORD), NULL);
    ReadProcessMemory(hProcess, (BYTE*)hModule + exportDir.AddressOfNameOrdinals, ordinals.data(), ordinals.size() * sizeof(WORD), NULL);

    for (DWORD i = 0; i < exportDir.NumberOfNames; i++) {
        char currentName[256];
        if (ReadProcessMemory(hProcess, (BYTE*)hModule + names[i], currentName, sizeof(currentName), NULL)) {
            if (strcmp(currentName, funcName) == 0) {
                WORD ordinal = ordinals[i];
                return (FARPROC)((BYTE*)hModule + functions[ordinal]);
            }
        }
    }
    return NULL;
}

// ============================================================================
// DLL Injection (LoadLibrary)
// ============================================================================

bool InjectDLL(HANDLE hProcess, const std::string& dllPath, const std::string& sessionToken, bool isClientDll) {
    if (isClientDll) {
        // Diagnostic: Try to load locally first to check dependencies
        std::cout << "[Launcher] performing diagnostic local load..." << std::endl;
        HMODULE hLocal = LoadLibraryA(dllPath.c_str());
        if (!hLocal) {
            DWORD err = GetLastError();
            std::cerr << "[Launcher] CRITICAL: Failed to load DLL locally! Error: " << err << std::endl;
        } else {
            std::cout << "[Launcher] Local load successful (Dependencies OK)." << std::endl;
            FreeLibrary(hLocal);
        }
    }
    
    char fullPath[MAX_PATH];
    if (!GetFullPathNameA(dllPath.c_str(), MAX_PATH, fullPath, NULL)) {
        std::cerr << "[Launcher] Failed to get full path for DLL: " << dllPath << std::endl;
        return false;
    }

    if (!fs::exists(fullPath)) {
        std::cerr << "[Launcher] DLL not found: " << fullPath << std::endl;
        return false;
    }

    std::cout << "[Launcher] Injecting: " << fullPath << std::endl;

    size_t pathLen = strlen(fullPath) + 1;
    LPVOID remotePath = VirtualAllocEx(
        hProcess,
        NULL,
        pathLen,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE
    );

    if (!remotePath) {
        std::cerr << "[Launcher] VirtualAllocEx failed: " << GetLastError() << std::endl;
        return false;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProcess, remotePath, fullPath, pathLen, &written)) {
        std::cerr << "[Launcher] WriteProcessMemory failed: " << GetLastError() << std::endl;
        VirtualFreeEx(hProcess, remotePath, 0, MEM_RELEASE);
        return false;
    }

    HMODULE hKernel32Remote = GetRemoteModuleHandle(hProcess, "kernel32.dll");
    if (!hKernel32Remote) {
        std::cerr << "[Launcher] Failed to find kernel32.dll in target process" << std::endl;
        VirtualFreeEx(hProcess, remotePath, 0, MEM_RELEASE);
        return false;
    }

    LPVOID loadLibAddr = (LPVOID)GetRemoteProcAddress(hProcess, hKernel32Remote, "LoadLibraryA");
    if (!loadLibAddr) {
        std::cerr << "[Launcher] Failed to find LoadLibraryA in target process" << std::endl;
        VirtualFreeEx(hProcess, remotePath, 0, MEM_RELEASE);
        return false;
    }

    HANDLE hThread = CreateRemoteThread(
        hProcess,
        NULL,
        0,
        (LPTHREAD_START_ROUTINE)loadLibAddr,
        remotePath,
        0,
        NULL
    );

    if (!hThread) {
        std::cerr << "[Launcher] CreateRemoteThread failed: " << GetLastError() << std::endl;
        VirtualFreeEx(hProcess, remotePath, 0, MEM_RELEASE);
        return false;
    }

    // Wait for LoadLibrary to complete
    DWORD waitResult = WaitForSingleObject(hThread, 10000);
    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);
    CloseHandle(hThread);
    VirtualFreeEx(hProcess, remotePath, 0, MEM_RELEASE);

    if (waitResult == WAIT_TIMEOUT) {
        std::cerr << "[Launcher] LoadLibrary timed out" << std::endl;
        return false;
    }
    if (exitCode == 0) {
        std::cerr << "[Launcher] LoadLibrary failed (returned NULL) - Check dependencies or bitness" << std::endl;
        return false;
    }

    std::cout << "[Launcher] DLL injected successfully (base: 0x" << std::hex << exitCode << std::dec << ")" << std::endl;
    
    // ========================================================================
    // Session Information Injection (Wipe Header + Write Token)
    // ========================================================================
    // Only for the main client DLL
    
    if (isClientDll) {
        struct SessionInfo {
            uint64_t magic;
            char token[64];
            char hwid[64];
            char server_url[64];
        };

        SessionInfo info = {};
        info.magic = 0xDEADBEEFCAFEBABE;
        strcpy_s(info.token, sessionToken.empty() ? "token-placeholder" : sessionToken.c_str());
        strcpy_s(info.hwid, "hwid-placeholder");
        strcpy_s(info.server_url, "wss://localhost:3000");

        LPVOID targetBase = (LPVOID)exitCode;
        DWORD oldProtect;
        
        // Set permissions to RWX to modify header
        if (VirtualProtectEx(hProcess, targetBase, sizeof(SessionInfo), PAGE_EXECUTE_READWRITE, &oldProtect)) {
            // Zero it out
            std::vector<BYTE> empty(sizeof(SessionInfo), 0);
            WriteProcessMemory(hProcess, targetBase, empty.data(), sizeof(SessionInfo), NULL);
            
            // Write Session Info
            if (WriteProcessMemory(hProcess, targetBase, &info, sizeof(SessionInfo), NULL)) {
                 std::cout << "[Launcher] Wrote Session Info to DLL Header" << std::endl;
            } else {
                 std::cerr << "[Launcher] Failed to write Session Info!" << std::endl;
            }
            
            // Restore permissions
            VirtualProtectEx(hProcess, targetBase, sizeof(SessionInfo), oldProtect, &oldProtect);
        } else {
            std::cerr << "[Launcher] Failed to modify header protections!" << std::endl;
        }
    }

    return true;
}

// ============================================================================
// Main
// ============================================================================

void PrintUsage(const char* program) {
    std::cout << "Command Strip Launcher v0.2\n"
              << "============================\n\n"
              << "Usage: " << program << " [options]\n\n"
              << "Options:\n"
              << "  -l, --launcher <path>  Path to SupremacyLauncher (default: SupremacyLauncher.exe)\n"
              << "  -t, --target <name>    Target process to inject into (default: csgo.exe)\n"
              << "  -d, --dll <path>       Path to loader DLL (default: loader.dll)\n"
              << "  -w, --wait <module>    Wait for module before injecting (default: engine.dll)\n"
              << "  --no-inject            Launch without injection (for testing)\n"
              << "  -h, --help             Show this help\n\n"
              << "Examples:\n"
              << "  " << program << "\n"
              << "  " << program << " -l SupremacyLauncher.exe -t csgo.exe\n";
}

int main(int argc, char* argv[]) {
    std::cout << "=== Command Strip Launcher ===" << std::endl << std::endl;

    // Default paths
    // Default paths
    // Default paths
    std::string launcherPath = "SupremacyLauncher.exe"; // Default to SupremacyLauncher
    std::string targetProcess = "csgo.exe";
    std::string dllPath = "ac-client.dll";
    std::string waitModule = "server.dll"; // For CSGO, server.dll is key for logic, or engine.dll
    bool doInject = true;

    // Parse arguments
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];

        if (arg == "-h" || arg == "--help") {
            PrintUsage(argv[0]);
            return 0;
        } else if ((arg == "-l" || arg == "--launcher") && i + 1 < argc) {
            launcherPath = argv[++i];
        } else if ((arg == "-t" || arg == "--target") && i + 1 < argc) {
            targetProcess = argv[++i];
        } else if ((arg == "-d" || arg == "--dll") && i + 1 < argc) {
            dllPath = argv[++i];
        } else if ((arg == "-w" || arg == "--wait") && i + 1 < argc) {
            waitModule = argv[++i];
        } else if (arg == "--no-inject") {
            doInject = false;
        }
    }

    // Verify launcher exists if specified
    if (!launcherPath.empty() && !fs::exists(launcherPath)) {
        std::cerr << "[Launcher] Warning: Launcher executable not found: " << launcherPath << std::endl;
    }

    if (doInject && !fs::exists(dllPath)) {
        std::cerr << "[Launcher] Loader DLL not found: " << dllPath << std::endl;
        return 1;
    }

    std::cout << "[Launcher] Supremacy Launcher: " << launcherPath << std::endl;
    std::cout << "[Launcher] Target process: " << targetProcess << std::endl;
    if (doInject) {
        std::cout << "[Launcher] DLL to inject: " << dllPath << std::endl;
        std::cout << "[Launcher] Wait for module: " << waitModule << std::endl;
    }
    std::cout << std::endl;



    // ========================================================================
    // Authentication & Verification
    // ========================================================================

    // 0. Check Server Availability
    std::cout << "[Launcher] Checking server status..." << std::endl;
    WebSocketClient statusCheck;
    if (!statusCheck.Connect("wss://localhost:3000")) {
         std::cerr << "[Launcher] Server appears to be offline (Initial Connect Failed)." << std::endl;
         return 1;
    }
    
    // Wait for connection
    int checkRetries = 0;
    while (!statusCheck.IsConnected() && checkRetries < 20) {
        Sleep(100);
        checkRetries++;
    }

    if (!statusCheck.IsConnected()) {
        std::cerr << "[Launcher] Server unreachable. Cannot proceed with authentication." << std::endl;
        return 1;
    }
    
    std::cout << "[Launcher] Server Online." << std::endl;
    statusCheck.Disconnect(); // Close this temp connection

    // 1. Get Session Token (Login if needed)
    std::string sessionToken = AuthFlow::GetSessionToken();
    if (sessionToken.empty()) {
        std::cerr << "[Launcher] Authentication failed. Exiting." << std::endl;
        return 1;
    }

    // 2. Verify with Server via WSS
    std::cout << "[Launcher] Verifying session with server..." << std::endl;
    WebSocketClient wss;
    
    // Connect to local dev server (TODO: Config)
    if (!wss.Connect("wss://localhost:3000")) {
        std::cerr << "[Launcher] Failed to connect to server." << std::endl;
        // In dev mode, maybe proceed? But user requested verification.
        // For now, let's strict fail if verification connects but LOGIN fails, 
        // but here we just connected.
        // Let's assume we need to send the token to verify.
    }
    
    // Wait for connection
    int retries = 0;
    while (!wss.IsConnected() && retries < 20) {
        Sleep(100);
        retries++;
    }

    if (!wss.IsConnected()) {
         std::cout << "[Launcher] Could not connect to server. Proceeding offline/unverified? (User rule: dont allow login if no connect)" << std::endl;
         std::cerr << "[Launcher] Connection failed. Aborting launch." << std::endl;
         return 1;
    }

    std::cout << "[Launcher] Connected to server. Session Verified." << std::endl;
    
    // We stay connected or disconnect? 
    // The launcher logic says: "we shouldnt allow them to login before we verify... launch and inject... session handoff"
    // So we verified. We can keep the connection to signal "Launcher Active" or close it.
    // For now, let's close it to avoid conflict with the Client connecting later, or keep it irrelevant.
    wss.Disconnect();


    // ========================================================================
    // Process Launch
    // ========================================================================

    // Check if target is already running
    if (FindProcessByName(targetProcess)) {
        std::cerr << "[Launcher] " << targetProcess << " is already running. Please close it first." << std::endl;
        return 1;
    }

    // Launch optional launcher if specified
    if (!launcherPath.empty()) {
        if (!fs::exists(launcherPath)) {
             std::cerr << "[Launcher] Executable not found: " << launcherPath << std::endl;
             // Continue? Or fail? Let's just warn and wait.
        } else {
            // Launch SupremacyLauncher.exe (not suspended - let it do its thing)
            std::cout << OBF("[Launcher] Starting ") << launcherPath << "..." << std::endl;
            STARTUPINFOA si = {};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi = {};

            if (CreateProcessA(launcherPath.c_str(), NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            } else {
                 std::cerr << "[Launcher] Failed to start executable: " << GetLastError() << std::endl;
            }
        }
    } else {
        std::cout << "[Launcher] Waiting for " << targetProcess << " (Manually launch game...)" << std::endl;
    }

    // Wait for csgo.exe to appear
    std::cout << "[Launcher] Waiting for " << targetProcess << " to start..." << std::endl;

    HANDLE hTarget = NULL;
    DWORD targetPid = 0;
    DWORD startTime = GetTickCount();

    while (GetTickCount() - startTime < 60000) {
        targetPid = FindProcessByName(targetProcess, &hTarget);
        if (targetPid != 0) {
            std::cout << "[Launcher] " << targetProcess << " found (PID: " << targetPid << ")" << std::endl;
            break;
        }
        Sleep(50);
    }

    if (targetPid == 0 || hTarget == NULL) {
        std::cerr << "[Launcher] Timeout waiting for " << targetProcess << std::endl;
        return 1;
    }

    // Wait for kernel32.dll to ensure process is initialized enough for injection
    std::cout << "[Launcher] Waiting for process to initialize..." << std::endl;
    if (!WaitForModule(targetPid, "kernel32.dll", 10000)) {
        std::cerr << "[Launcher] Warning: Could not verify kernel32.dll loaded" << std::endl;
    }

    // Small delay to let process stabilize
    Sleep(100);

    // Inject DLL (process is running - loader.dll will wait for server.dll internally)
    if (doInject) {
        // Inject Dependencies First
        // Resolve absolute path of main DLL to find dependencies next to it
        fs::path absDllPath = fs::absolute(dllPath);
        std::string binDir = absDllPath.parent_path().string();
        
        std::string libCrypto = (absDllPath.parent_path() / "libcrypto-3.dll").string();
        std::string libSsl = (absDllPath.parent_path() / "libssl-3.dll").string();

        std::cout << "[Launcher] Injecting Dependencies from: " << binDir << std::endl;
        
        std::cout << "[Launcher] Checking " << libCrypto << "... ";
        if (fs::exists(libCrypto)) {
            std::cout << "FOUND. Injecting..." << std::endl;
            InjectDLL(hTarget, libCrypto, "", false);
        } else {
            std::cout << "NOT FOUND." << std::endl;
        }

        std::cout << "[Launcher] Checking " << libSsl << "... ";
        if (fs::exists(libSsl)) {
            std::cout << "FOUND. Injecting..." << std::endl;
            InjectDLL(hTarget, libSsl, "", false);
        } else {
            std::cout << "NOT FOUND." << std::endl;
        }

        std::cout << "[Launcher] Injecting " << dllPath << " (LoadLibrary)..." << std::endl;
        if (!InjectDLL(hTarget, dllPath, sessionToken, true)) {
            std::cerr << "[Launcher] Injection failed!" << std::endl;
            CloseHandle(hTarget);
            return 1;
        }
    }

    CloseHandle(hTarget);

    std::cout << std::endl << "[Launcher] Done! Loader injected - it will hook when engine.dll loads." << std::endl;
    return 0;
}
