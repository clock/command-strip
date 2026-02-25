#include <windows.h>
#include <shellapi.h>
#include <cstdio>
#include <cstdarg>
#include "hooks.hpp"
#include "obf_str.hpp"

// ============================================================================
// Command Strip Loader - DLL Entry Point
//
// This DLL is injected by the launcher before the game starts.
// It hooks integrity checks to allow modified client.dll/server.dll to load.
// ============================================================================

// Debug console state (global so hooks.cpp can access it)
#ifdef _DEBUG
bool g_consoleAttached = false;
#endif

// Log function that works in both debug and release
static void Log(const char* message) {
#ifdef _DEBUG
    if (g_consoleAttached) {
        printf("%s", message);
    } else {
        OutputDebugStringA(message);
    }
#else
    OutputDebugStringA(message);
#endif
}

static void LogF(const char* format, ...) {
    char buffer[512];
    va_list args;
    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    Log(buffer);
}

// Thread that initializes hooks after engine.dll loads
static HANDLE g_initThread = nullptr;

#include "websocket_client.hpp"
#include "auth_callback_server.hpp"
#include <string>
#include <vector>
#include <wincrypt.h>
#pragma comment(lib, "crypt32.lib")

// Global Client
websocket_client g_wsClient;
auth_callback_server g_authServer;
HMODULE g_hModule = nullptr;
std::string g_sessionToken;
void* g_blobMemory = nullptr;
DWORD g_blobSize = 0;
DWORD g_entryOffset = 0;

// Base64 Decode Helper
std::vector<BYTE> DecodeBase64(const std::string& encoded) {
    DWORD decoded_len = 0;
    CryptStringToBinaryA(encoded.c_str(), 0, CRYPT_STRING_BASE64, NULL, &decoded_len, NULL, NULL);
    if (decoded_len == 0) return {};
    std::vector<BYTE> data(decoded_len);
    CryptStringToBinaryA(encoded.c_str(), 0, CRYPT_STRING_BASE64, data.data(), &decoded_len, NULL, NULL);
    return data;
}

void StartWSS(const std::string& token, const std::string& url) {
     g_sessionToken = token;
     LogF("[CommandStrip] Got Token: %s... Connecting to %s\n", token.substr(0, 10).c_str(), url.c_str());

     g_wsClient.set_connection_callback([](bool connected) {
        if (connected) {
             Log(OBF("[CommandStrip] Connected to Server\n"));
             std::string hwid = OBF("dummy-hwid"); 
             g_wsClient.send_message(OBF("{\"type\":\"login\",\"version\":\"1.0.0\",\"token\":\"") + g_sessionToken + OBF("\",\"hwid\":\"") + hwid + OBF("\"}"));
        } else {
             Log(OBF("[CommandStrip] Connection Failed/Closed\n"));
        }
    });

    g_wsClient.set_message_callback([](const std::string& msg) {
         // Simple JSON check (robustness TODO)
         // Assuming json_utils usage or manual parse for speed/simplicity here
         
         if (msg.find(OBF("login_success")) != std::string::npos) {
             Log(OBF("[CommandStrip] Login Successful! Requesting Metadata...\n"));
             g_wsClient.send_message(OBF("{\"type\":\"request_metadata\",\"module\":\"blobs\"}"));
         }
         else if (msg.find(OBF("metadata")) != std::string::npos) {
             // Parse size and entry_offset
             // Example: {"type":"metadata","size":123,"entry":456}
             // Rough parsing
             size_t size_pos = msg.find(OBF("\"size\":"));
             if (size_pos != std::string::npos) {
                 g_blobSize = std::strtoul(msg.c_str() + size_pos + 7, nullptr, 10);
             }
             size_t entry_pos = msg.find(OBF("\"entry\":"));
             if (entry_pos != std::string::npos) {
                 g_entryOffset = std::strtoul(msg.c_str() + entry_pos + 8, nullptr, 10);
             }
             
             LogF(OBF("[CommandStrip] Metadata: Size=%d, Entry=%d. Allocating...\n"), g_blobSize, g_entryOffset);
             
             g_blobMemory = VirtualAlloc(NULL, g_blobSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
             if (g_blobMemory) {
                 char addr[32];
                 sprintf_s(addr, "%p", g_blobMemory); // Format as hex string? Node might handle 0x...
                 // Convert pointer to uint64 string for JSON
                 std::string addrStr = std::to_string((uint64_t)g_blobMemory);
                 
                 LogF(OBF("[CommandStrip] Allocated at %p. Requesting Map...\n"), g_blobMemory);
                 g_wsClient.send_message(OBF("{\"type\":\"request_map\",\"module\":\"blobs\",\"address\":\"") + addrStr + OBF("\"}"));
             } else {
                 Log(OBF("[CommandStrip] VirtualAlloc Failed!\n"));
             }
         }
         else if (msg.find(OBF("mapped_blob")) != std::string::npos) {
             Log(OBF("[CommandStrip] Received Mapped Blob! Decoding...\n"));
             // Extract data
             size_t data_pos = msg.find(OBF("\"data\":\""));
             if (data_pos != std::string::npos) {
                 size_t end_pos = msg.find(OBF("\""), data_pos + 8);
                 std::string base64 = msg.substr(data_pos + 8, end_pos - (data_pos + 8));
                 
                 std::vector<BYTE> bin = DecodeBase64(base64);
                 if (bin.size() > 0 && g_blobMemory) {
                     memcpy(g_blobMemory, bin.data(), bin.size());
                     Log(OBF("[CommandStrip] Blob Written to Memory.\n"));
                     
                     // Inject Token into DOS Header (limit 60 chars)
                     if (g_sessionToken.length() < 60) {
                         memcpy((char*)g_blobMemory + 0x40, g_sessionToken.c_str(), g_sessionToken.length() + 1);
                         Log(OBF("[CommandStrip] Token Injected into DOS Header.\n"));
                     }
                     
                     // Execute
                     typedef void(*EntryPoint_t)();
                     EntryPoint_t entry = (EntryPoint_t)((char*)g_blobMemory + g_entryOffset);
                     
                     LogF(OBF("[CommandStrip] Executing Entry Point at %p\n"), entry);
                     // Pass Base Address (g_blobMemory) as parameter to EntryPoint
                     CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)entry, g_blobMemory, 0, NULL);
                 } else {
                     Log(OBF("[CommandStrip] Decode Failed or Memory Invalid!\n"));
                 }
             }
         }
         else if (msg.find(OBF("heartbeat")) != std::string::npos) {
             g_wsClient.send_message(OBF("{\"type\":\"heartbeat_ack\"}"));
         }
    });



    if (g_wsClient.connect(url)) {
        Log(OBF("[CommandStrip] Connecting...\n"));
    }
}


struct SessionInfo {
    uint64_t magic;
    char token[64];
    char hwid[64];
    char server_url[64];
};

void StartAnticheat() {
    Log(OBF("[CommandStrip] Checking for injected session...\n"));

    // Check DOS Header for SessionInfo (written by launcher)
    if (g_hModule) {
        SessionInfo* info = (SessionInfo*)g_hModule;
        // 0xDEADBEEFCAFEBABE
        if (info->magic == 0xDEADBEEFCAFEBABE) {
            Log(OBF("[CommandStrip] Found Session in Header!\n"));
            std::string token(info->token);
             // Ensure null termination if max length
             token = token.substr(0, 64);
             // Remove any trailing nulls if std::string ctor didn't stop (it stops at null)
             
            LogF(OBF("[CommandStrip] Token: %s\n"), token.c_str());

            std::string url(info->server_url);
            // Ensure null termination and validity
            if (url.length() > 0 && url.length() < 64) {
                 // Remove any potential trailing nulls
                 url = std::string(url.c_str()); 
            } else {
                url = OBF("wss://localhost:3000"); // Default fallback
            }

            LogF(OBF("[CommandStrip] Server URL: %s\n"), url.c_str());
            StartWSS(token, url);
            return;
        }
    }

    Log(OBF("[CommandStrip] No session in header. Fallback to Auth Server...\n"));
    
    int port = g_authServer.start([](const std::string& token, const std::string& steamid, int64_t expires) {
        Log(OBF("[CommandStrip] Auth Callback Received!\n"));
        StartWSS(token, OBF("wss://localhost:3000"));
    });

    if (port == 0) {
        Log(OBF("[CommandStrip] Failed to start Auth Server\n"));
        return;
    }

    LogF(OBF("[CommandStrip] Auth Server listening on port %d\n"), port);

    // Open Browser
    std::string url = OBF("http://localhost:3000/login?callback_port=") + std::to_string(port);
    ShellExecuteA(NULL, OBF("open"), url.c_str(), NULL, NULL, SW_SHOWNORMAL);
    Log(OBF("[CommandStrip] Browser opened for login...\n"));
}

DWORD WINAPI InitThread(LPVOID lpParam) {
    g_hModule = (HMODULE)lpParam;
#ifdef _DEBUG
    // Allocate debug console
    g_consoleAttached = AllocConsole() != 0;
    if (g_consoleAttached) {
        SetConsoleTitleA(OBF("Command Strip - Anti-Cheat Loader"));

        FILE* fp = nullptr;
        freopen_s(&fp, OBF("CONIN$"), OBF("r"), stdin);
        freopen_s(&fp, OBF("CONOUT$"), OBF("w"), stdout);
        freopen_s(&fp, OBF("CONOUT$"), OBF("w"), stderr);

        printf(OBF("========================================\n"));
        printf(OBF("  Command Strip Loader - Debug Console\n"));
        printf(OBF("========================================\n\n"));
    }
#endif

    Log(OBF("[CommandStrip] Loader DLL attached\n"));

    // Initialize logic
    StartAnticheat();

    // Loop
    while (true) {
        Sleep(100);
    }
    
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call) {
    case DLL_PROCESS_ATTACH:
        OutputDebugStringA("[CommandStrip] DllMain Loaded\n");
        // Disable thread notifications for performance
        DisableThreadLibraryCalls(hModule);

        // Start initialization in a separate thread
        // This prevents DllMain from blocking while waiting for engine.dll
        g_initThread = CreateThread(nullptr, 0, InitThread, hModule, 0, nullptr);
        if (!g_initThread) {
            OutputDebugStringA(OBF("[CommandStrip] Failed to create init thread\n"));
        }
        break;

    case DLL_PROCESS_DETACH:
        // Wait for init thread if still running
        if (g_initThread) {
            WaitForSingleObject(g_initThread, 1000);
            CloseHandle(g_initThread);
            g_initThread = nullptr;
        }

        // Cleanup hooks
        Loader::Hooks::Shutdown();

#ifdef _DEBUG
        // Free debug console
        if (g_consoleAttached) {
            FreeConsole();
            g_consoleAttached = false;
        }
#endif
        break;
    }
    return TRUE;
}
