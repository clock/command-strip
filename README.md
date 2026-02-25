# command-strip

> **This project is unfinished and was never completed.** It was a planned recode of a custom anti-cheat system for CS:GO that never reached a functional state. The code is published as-is for reference.

> **GitHub:** [github.com/clock/command-strip](https://github.com/clock/command-strip)

---

## Concept

The design goal was to build an anti-cheat that functions similarly to how VAC (Valve Anti-Cheat) operates internally.

VAC works by periodically downloading encrypted scanning modules from Valve's servers directly into the game process. These modules are decrypted and manually mapped into a private region of memory — never written to disk — then executed to perform their checks (scanning for known cheat signatures, inspecting loaded modules, checking memory integrity, etc.). Once a module finishes its scan, it is wiped from memory and unloaded. This makes VAC's detection logic a moving target: the modules change over time, they are never exposed on disk, and the window during which any given scan routine exists in memory is minimal.

command-strip was designed around the same principle. The `ac-client.dll`, injected into the game process via the launcher, would connect to a backend over an encrypted WebSocket connection and receive **logic blobs** — small position-independent DLLs containing detection routines. These blobs would be manually mapped directly into a private `PAGE_EXECUTE_READWRITE` allocation, executed to perform their scanning task, then unloaded and the memory freed. The backend could push new or updated blobs at any time without requiring a client update, and no detection logic would ever exist on the user's disk.

The `mutator` component addressed the other side of the problem: making the game binaries themselves a moving target on disk, so that external cheats relying on hardcoded byte signatures or data offsets against the stock CS:GO DLLs would simply fail to find what they're looking for.

---

## Components

### `mutator/` — PE Binary Mutator (x64 CLI)
Rewrites CS:GO DLLs on disk to break external cheat signatures and offset assumptions.

| Module | Description |
|---|---|
| `netvar_scrambler` | Replaces netvar string literals in `.rdata` with random names (`m_iHealth` → junk) |
| `offset_shifter` | Pads the `.data` section by a random amount and patches all absolute references via the PE relocation table |
| `zydis_mutator` | x86-64 disassembly-guided mutations using Zydis |
| `lief_wrapper` | LIEF-based PE parsing, section access, and binary rebuild |
| `mba_logic` | Mixed Boolean Algebra transformations |

### `ac-client/` — Injected DLL (Win32)
Loaded into the game process at runtime. Authenticates with the backend, receives logic blobs, and manually maps and executes them in memory.

| Module | Description |
|---|---|
| `hooks` | Inline function hooks |
| `pattern_scanner` | Signature-based memory scanning |
| `websocket_client` | Encrypted WebSocket connection to backend |
| `mapper` | Manual PE mapping of received logic blobs |
| `auth_callback_server` | Local HTTP server for Steam OAuth callback |

### `ac-launcher/` — Process Launcher (Win32 EXE)
Handles Steam authentication and injects `ac-client.dll` into the game process.

| Module | Description |
|---|---|
| `auth/auth_flow` | Steam authentication flow |
| `network/websocket_client` | WebSocket client |
| `utils/token_storage` | DPAPI-encrypted token persistence |

### `logic-blobs/` — Detection Logic DLL (Win32)
A blob containing the actual scanning routines, intended to be streamed from the backend and manually mapped by `ac-client` rather than loaded from disk.

| Module | Description |
|---|---|
| `sig_scanner` | Signature pattern scanning |
| `vmt_scanner` | Virtual method table scanning |

---

## Building

**Requirements:**
- Visual Studio 2022 (MSVC v145)
- C++17

**Dependencies** (place under `deps/`):
- [LIEF](https://github.com/lief-project/LIEF) — PE parsing and manipulation → `deps/lief/`
- [Zydis](https://github.com/zyantific/zydis) — x86-64 disassembler → `deps/zydis/` (included as VS project)
- [OpenSSL](https://github.com/openssl/openssl) — TLS → `deps/openssl/`

Open `command_strip.sln` in Visual Studio and build. The mutator outputs to `bin/mutator.exe`.

---

## Third-Party

- [nlohmann/json](https://github.com/nlohmann/json) — MIT license, single-header JSON library (`ac-client/include/nlohmann/json.hpp`)
