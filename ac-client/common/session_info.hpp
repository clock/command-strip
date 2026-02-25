#pragma once
#include <cstdint>

// This structure is written to the beginning of the injected DLL (overwriting the DOS header)
// Max size should be kept small (< 200 bytes ideally to avoid hitting NT headers, though usually there is space)
// DOS Header is 64 bytes. NT Headers start at e_lfanew. 
// A typical small stub DOS header has plenty of room before PE header if we overwrite everything.
// But safetly, we replace the first page or so? No, usually just the header.
// Let's assume we have at least 64 bytes, probably more.
// Usually e_lfanew is at 0x3C.
// We probably want to overwrite starting at 0 if we zero the whole thing.

namespace ac {

    struct SessionInfo {
        uint64_t magic;      // 0xDEADBEEFCAFEBABE - To verify it's our struct
        char token[64];      // Session Token (UUID is 36 chars usually)
        char hwid[64];       // HWID string
        char server_url[64]; // WSS URL
    };

}
