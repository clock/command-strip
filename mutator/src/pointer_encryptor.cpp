#include "pointer_encryptor.hpp"
#include <Zydis/Zydis.h>
#include <fstream>
#include <iostream>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <cstring>

namespace Mutator {

PointerEncryptor::PointerEncryptor() : rng_(std::random_device{}()) {}
PointerEncryptor::~PointerEncryptor() = default;

void PointerEncryptor::set_seed(uint32_t seed) {
    seed_ = seed;
    rng_.seed(seed);
}

void PointerEncryptor::set_dry_run(bool enabled) {
    dry_run_ = enabled;
}

void PointerEncryptor::set_verbose(bool enabled) {
    verbose_ = enabled;
}

void PointerEncryptor::set_architecture(bool is_64bit) {
    is_64bit_ = is_64bit;
}

void PointerEncryptor::add_target(const PointerTarget& target) {
    targets_.push_back(target);
}

void PointerEncryptor::clear_targets() {
    targets_.clear();
    access_sites_.clear();
    stats_ = EncryptionStats{};
}

void PointerEncryptor::load_csgo_targets() {
    // CS:GO Legacy specific signatures for finding global pointers
    // These are common patterns used to access the pointers
    // NOTE: This method uses signature scanning which may have false positives
    // Prefer load_csgo_offsets_hazedumper() for exact offsets

    // s_pLocalPlayer - accessed via GetLocalPlayer() in client.dll
    // Pattern: A1 ?? ?? ?? ?? 85 C0 74 (mov eax, [s_pLocalPlayer]; test eax, eax; jz)
    // x64 pattern: 48 8B 05 ?? ?? ?? ?? 48 85 C0 (mov rax, [rip+disp]; test rax, rax)
    PointerTarget local_player;
    local_player.name = "s_pLocalPlayer";
    if (is_64bit_) {
        // x64: mov rax, [rip+disp] pattern
        local_player.signature = "48 8B 05 ?? ?? ?? ?? 48 85 C0";
    } else {
        // x86: mov eax, [addr] pattern
        local_player.signature = "A1 ?? ?? ?? ?? 85 C0 74";
    }
    targets_.push_back(local_player);

    // cl_entitylist - global entity list pointer
    // Pattern varies but commonly: 8B 0D ?? ?? ?? ?? (mov ecx, [cl_entitylist])
    PointerTarget entity_list;
    entity_list.name = "cl_entitylist";
    if (is_64bit_) {
        entity_list.signature = "48 8B 0D ?? ?? ?? ?? 48 85 C9";
    } else {
        entity_list.signature = "8B 0D ?? ?? ?? ?? 85 C9";
    }
    targets_.push_back(entity_list);

    // dwClientState - engine client state
    PointerTarget client_state;
    client_state.name = "dwClientState";
    if (is_64bit_) {
        client_state.signature = "48 8B 15 ?? ?? ?? ?? 48 85 D2";
    } else {
        client_state.signature = "8B 15 ?? ?? ?? ?? 85 D2";
    }
    targets_.push_back(client_state);

    std::cout << "[PointerEncryptor] Loaded " << targets_.size()
              << " CS:GO targets for " << (is_64bit_ ? "x64" : "x86") << " (signature mode)" << std::endl;
}

void PointerEncryptor::load_csgo_offsets_hazedumper() {
    // Offsets verified via IDA Pro pattern scanning using config.json signatures
    // Pattern: 8D 34 85 ? ? ? ? 89 15 ? ? ? ? 8B 41 08 8B 48 04 83 F9 FF
    // Found at: 0x102B9099, extracted RVA: 0xDEB99C

    targets_.clear();

    // ==========================================================================
    // dwLocalPlayer - THE most critical offset for external cheats
    // This is where the local player entity pointer is stored
    // External cheats read this to get the player's position, health, etc.
    // ==========================================================================
    PointerTarget local_player;
    local_player.name = "dwLocalPlayer";
    local_player.data_rva = 0xDEB99C;
    local_player.found = true;
    targets_.push_back(local_player);

    std::cout << "[PointerEncryptor] Loaded " << targets_.size()
              << " CS:GO target (dwLocalPlayer only)" << std::endl;

    // Mark stats
    stats_.pointers_found = targets_.size();
}

// ============================================================================
// Signature Parsing and Matching
// ============================================================================

bool PointerEncryptor::parse_signature(
    const std::string& sig,
    std::vector<uint8_t>& bytes,
    std::vector<bool>& mask) const {

    bytes.clear();
    mask.clear();

    std::istringstream stream(sig);
    std::string token;

    while (stream >> token) {
        if (token == "??" || token == "?") {
            bytes.push_back(0x00);
            mask.push_back(false);  // Wildcard - don't match
        } else {
            try {
                uint8_t byte = static_cast<uint8_t>(std::stoul(token, nullptr, 16));
                bytes.push_back(byte);
                mask.push_back(true);  // Must match
            } catch (...) {
                std::cerr << "[PointerEncryptor] Invalid signature byte: " << token << std::endl;
                return false;
            }
        }
    }

    return !bytes.empty();
}

bool PointerEncryptor::match_signature(
    const std::vector<uint8_t>& data,
    size_t offset,
    const std::string& signature) const {

    std::vector<uint8_t> sig_bytes;
    std::vector<bool> sig_mask;

    if (!parse_signature(signature, sig_bytes, sig_mask)) {
        return false;
    }

    if (offset + sig_bytes.size() > data.size()) {
        return false;
    }

    for (size_t i = 0; i < sig_bytes.size(); ++i) {
        if (sig_mask[i] && data[offset + i] != sig_bytes[i]) {
            return false;
        }
    }

    return true;
}

std::vector<size_t> PointerEncryptor::find_all_signature_matches(
    const std::vector<uint8_t>& data,
    const std::string& signature) const {

    std::vector<size_t> matches;
    std::vector<uint8_t> sig_bytes;
    std::vector<bool> sig_mask;

    if (!parse_signature(signature, sig_bytes, sig_mask)) {
        return matches;
    }

    if (sig_bytes.empty() || data.size() < sig_bytes.size()) {
        return matches;
    }

    for (size_t i = 0; i <= data.size() - sig_bytes.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < sig_bytes.size(); ++j) {
            if (sig_mask[j] && data[i + j] != sig_bytes[j]) {
                match = false;
                break;
            }
        }
        if (match) {
            matches.push_back(i);
        }
    }

    return matches;
}

// ============================================================================
// Main Operations
// ============================================================================

bool PointerEncryptor::scan(
    const std::vector<uint8_t>& text_section,
    uint64_t text_rva,
    uint64_t image_base) {

    image_base_ = image_base;
    access_sites_.clear();

    // Preserve pointers_found count if using hazedumper offsets
    size_t preserved_count = stats_.pointers_found;
    stats_ = EncryptionStats{};
    stats_.pointers_found = preserved_count;

    std::cout << "[PointerEncryptor] Scanning " << text_section.size()
              << " bytes of .text section" << std::endl;

    // Initialize Zydis decoder
    ZydisDecoder decoder;
    ZydisDecoderInit(&decoder,
        is_64bit_ ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32,
        is_64bit_ ? ZYDIS_STACK_WIDTH_64 : ZYDIS_STACK_WIDTH_32);

    ZydisFormatter formatter;
    ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL);

    // For each target pointer, find signature matches OR use pre-set RVA
    for (auto& target : targets_) {
        // If using hazedumper offsets, we already know the exact RVA
        if (target.found && target.data_rva != 0) {
            std::cout << "[PointerEncryptor] " << target.name
                      << " at RVA 0x" << std::hex << target.data_rva << std::dec
                      << " (hazedumper offset)" << std::endl;
            // stats_.pointers_found already set in load_csgo_offsets_hazedumper()
            continue;  // Skip signature scanning for this target
        }

        // Signature-based scanning
        auto matches = find_all_signature_matches(text_section, target.signature);

        if (matches.empty()) {
            std::cout << "[PointerEncryptor] WARNING: No matches for " << target.name
                      << " (signature: " << target.signature << ")" << std::endl;
            continue;
        }

        std::cout << "[PointerEncryptor] Found " << matches.size()
                  << " matches for " << target.name << std::endl;

        // Parse the signature to find where the address/displacement is
        std::vector<uint8_t> sig_bytes;
        std::vector<bool> sig_mask;
        parse_signature(target.signature, sig_bytes, sig_mask);

        // The address is typically in the wildcard bytes after the opcode
        // For x64 RIP-relative: opcode is 3 bytes, displacement is 4 bytes
        // For x86 absolute: opcode is 1-2 bytes, address is 4 bytes

        for (size_t match_offset : matches) {
            // Decode the instruction at this location
            ZydisDecodedInstruction instr;
            ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
                &decoder,
                text_section.data() + match_offset,
                text_section.size() - match_offset,
                &instr, operands))) {
                continue;
            }

            // Look for memory operand to extract the target address
            for (int i = 0; i < instr.operand_count_visible; ++i) {
                if (operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    uint64_t target_addr = 0;

                    if (is_64bit_ && operands[i].mem.base == ZYDIS_REGISTER_RIP) {
                        // RIP-relative addressing
                        uint64_t instr_rva = text_rva + match_offset;
                        int64_t disp = operands[i].mem.disp.value;
                        target_addr = image_base + instr_rva + instr.length + disp;
                        target.data_rva = instr_rva + instr.length + disp;
                    } else if (!is_64bit_ && operands[i].mem.base == ZYDIS_REGISTER_NONE) {
                        // Absolute addressing (x86)
                        target_addr = static_cast<uint64_t>(operands[i].mem.disp.value);
                        target.data_rva = target_addr - image_base;
                    }

                    if (target_addr != 0) {
                        target.found = true;
                        stats_.pointers_found++;

                        // Create access site
                        AccessSite site;
                        site.rva = text_rva + match_offset;
                        site.length = instr.length;
                        site.target_rva = target.data_rva;

                        // Format disassembly for debugging
                        char disasm_buf[256];
                        ZydisFormatterFormatInstruction(
                            &formatter, &instr, operands,
                            instr.operand_count_visible,
                            disasm_buf, sizeof(disasm_buf),
                            image_base + site.rva, nullptr);
                        site.disasm = disasm_buf;

                        // Determine patch strategy
                        determine_patch_strategy(site);

                        access_sites_.push_back(site);
                        stats_.access_sites_found++;

                        if (verbose_) {
                            std::cout << "  [" << target.name << "] 0x" << std::hex
                                      << site.rva << ": " << site.disasm
                                      << " -> data@0x" << target.data_rva << std::dec << std::endl;
                        }

                        break;  // Found the memory operand
                    }
                }
            }
        }

        if (target.found) {
            std::cout << "[PointerEncryptor] Located " << target.name
                      << " at .data RVA 0x" << std::hex << target.data_rva << std::dec << std::endl;
        }
    }

    std::cout << "[PointerEncryptor] Scan complete: " << stats_.pointers_found
              << " pointers, " << stats_.access_sites_found << " access sites" << std::endl;

    return stats_.pointers_found > 0;
}

void PointerEncryptor::determine_patch_strategy(AccessSite& site) {
    // Determine how we can patch this access site
    //
    // For inline XOR patching, we need space for:
    // - Original instruction (site.length bytes)
    // - XOR instruction (5-6 bytes for 32-bit key, 10 bytes for 64-bit key)
    //
    // Strategies:
    // 1. inline_xor32: If 32-bit key is sufficient and we have ~5 extra bytes
    // 2. inline_xor64: If we need 64-bit key and have ~10 extra bytes
    // 3. trampoline: Jump to code cave, execute original + XOR, jump back
    // 4. skip: Cannot safely patch

    // For now, assume 32-bit keys are sufficient (they break external readers either way)
    // The XOR instruction size:
    // - xor eax, imm32 = 5 bytes (opcode 35 + 4 byte imm)
    // - xor r32, imm32 = 6 bytes (opcode 81 F0-F7 + 4 byte imm)
    // - xor rax, imm32 = 6 bytes (REX.W + opcode 35 + 4 byte imm)
    // - xor r64, imm32 = 7 bytes (REX.W + opcode 81 + modrm + 4 byte imm)

    size_t xor_size = is_64bit_ ? 7 : 6;
    size_t total_needed = site.length + xor_size;

    // For this implementation, we'll use the simpler approach:
    // Assume there's usually some slack (NOPs, alignment) after instructions
    // In practice, we may need to use trampolines for tight spots

    site.available_space = 0;  // Will be calculated during patch phase
    site.patchable = true;     // Optimistic - will verify during patching
    site.patch_strategy = is_64bit_ ? "inline_xor64" : "inline_xor32";
}

void PointerEncryptor::generate_keys() {
    std::cout << "[PointerEncryptor] Generating XOR keys (seed: " << seed_ << ")" << std::endl;

    rng_.seed(seed_);

    for (auto& target : targets_) {
        if (!target.found) continue;

        // Generate a random XOR key
        // For better compatibility, use 32-bit keys (work on both x86 and x64)
        target.xor_key = static_cast<uint32_t>(rng_());

        // Avoid keys that are all zeros or all ones
        while (target.xor_key == 0 || target.xor_key == 0xFFFFFFFF) {
            target.xor_key = static_cast<uint32_t>(rng_());
        }

        std::cout << "  " << target.name << ": XOR key = 0x"
                  << std::hex << target.xor_key << std::dec << std::endl;
    }
}

bool PointerEncryptor::encrypt_pointers(
    std::vector<uint8_t>& data_section,
    uint64_t data_rva) {

    if (dry_run_) {
        std::cout << "[PointerEncryptor] DRY RUN: Would encrypt pointers in .data" << std::endl;
        return true;
    }

    std::cout << "[PointerEncryptor] Encrypting pointers in .data section" << std::endl;

    for (const auto& target : targets_) {
        if (!target.found) continue;

        // Calculate offset within data section
        if (target.data_rva < data_rva) {
            std::cerr << "[PointerEncryptor] ERROR: " << target.name
                      << " RVA 0x" << std::hex << target.data_rva
                      << " is before .data section start 0x" << data_rva << std::dec << std::endl;
            continue;
        }

        size_t offset = static_cast<size_t>(target.data_rva - data_rva);
        size_t ptr_size = is_64bit_ ? 8 : 4;

        if (offset + ptr_size > data_section.size()) {
            std::cerr << "[PointerEncryptor] ERROR: " << target.name
                      << " extends beyond .data section" << std::endl;
            continue;
        }

        // Read current pointer value
        uint64_t current_value = 0;
        memcpy(&current_value, data_section.data() + offset, ptr_size);

        // XOR encrypt it
        uint64_t encrypted_value = current_value ^ target.xor_key;

        // Write back
        memcpy(data_section.data() + offset, &encrypted_value, ptr_size);

        stats_.pointers_encrypted++;
        stats_.bytes_modified += ptr_size;

        std::cout << "  " << target.name << ": 0x" << std::hex << current_value
                  << " -> 0x" << encrypted_value << std::dec << std::endl;
    }

    return stats_.pointers_encrypted > 0;
}

bool PointerEncryptor::patch_access_sites(
    std::vector<uint8_t>& text_section,
    uint64_t text_rva) {

    if (dry_run_) {
        std::cout << "[PointerEncryptor] DRY RUN: Would patch "
                  << access_sites_.size() << " access sites" << std::endl;
        return true;
    }

    std::cout << "[PointerEncryptor] Patching access sites in .text section" << std::endl;

    // Build a map from data_rva to xor_key for quick lookup
    std::unordered_map<uint64_t, uint64_t> rva_to_key;
    for (const auto& target : targets_) {
        if (target.found) {
            rva_to_key[target.data_rva] = target.xor_key;
        }
    }

    for (auto& site : access_sites_) {
        auto key_it = rva_to_key.find(site.target_rva);
        if (key_it == rva_to_key.end()) {
            stats_.access_sites_skipped++;
            continue;
        }

        uint64_t xor_key = key_it->second;
        size_t offset = static_cast<size_t>(site.rva - text_rva);

        if (offset + site.length > text_section.size()) {
            std::cerr << "[PointerEncryptor] ERROR: Access site at 0x"
                      << std::hex << site.rva << " is out of bounds" << std::dec << std::endl;
            stats_.access_sites_skipped++;
            continue;
        }

        // For now, we'll skip actual patching of access sites
        // This is the complex part that requires careful instruction rewriting
        //
        // The simpler approach: just encrypt the pointer and let the game crash
        // Then add a loader/hook that decrypts at runtime
        //
        // TODO: Implement proper inline XOR injection:
        // 1. Decode the original instruction
        // 2. Find the target register
        // 3. Generate: [original MOV] + [XOR reg, key]
        // 4. If size exceeds original, use trampoline

        std::cout << "  SKIP (not implemented): 0x" << std::hex << site.rva
                  << " " << site.disasm << std::dec << std::endl;
        stats_.access_sites_skipped++;
    }

    // For now, we're encrypting pointers but NOT patching access sites
    // This means the game will crash unless a loader decrypts at runtime
    std::cout << "\n[PointerEncryptor] WARNING: Access site patching not fully implemented!" << std::endl;
    std::cout << "  Pointers are encrypted but access sites are NOT patched." << std::endl;
    std::cout << "  The game will crash unless you use a loader to decrypt at runtime." << std::endl;

    return true;
}

// ============================================================================
// Export/Import
// ============================================================================

bool PointerEncryptor::export_mapping_json(const std::string& path) const {
    std::ofstream file(path);
    if (!file.is_open()) {
        std::cerr << "[PointerEncryptor] Failed to open file for writing: " << path << std::endl;
        return false;
    }

    file << "{\n";
    file << "  \"seed\": " << seed_ << ",\n";
    file << "  \"version\": 1,\n";
    file << "  \"architecture\": \"" << (is_64bit_ ? "x64" : "x86") << "\",\n";
    file << "  \"pointers\": {\n";

    bool first = true;
    for (const auto& target : targets_) {
        if (!target.found) continue;

        if (!first) file << ",\n";
        first = false;

        file << "    \"" << target.name << "\": {\n";
        file << "      \"data_rva\": \"0x" << std::hex << target.data_rva << "\",\n";
        file << "      \"xor_key\": \"0x" << target.xor_key << std::dec << "\",\n";
        file << "      \"signature\": \"" << target.signature << "\"\n";
        file << "    }";
    }

    file << "\n  },\n";
    file << "  \"access_sites\": " << access_sites_.size() << ",\n";
    file << "  \"stats\": {\n";
    file << "    \"pointers_found\": " << stats_.pointers_found << ",\n";
    file << "    \"pointers_encrypted\": " << stats_.pointers_encrypted << ",\n";
    file << "    \"access_sites_found\": " << stats_.access_sites_found << ",\n";
    file << "    \"access_sites_patched\": " << stats_.access_sites_patched << ",\n";
    file << "    \"access_sites_skipped\": " << stats_.access_sites_skipped << "\n";
    file << "  }\n";
    file << "}\n";

    file.close();
    std::cout << "[PointerEncryptor] Exported mapping to: " << path << std::endl;
    return true;
}

bool PointerEncryptor::import_mapping_json(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        std::cerr << "[PointerEncryptor] Failed to open file for reading: " << path << std::endl;
        return false;
    }

    std::string content((std::istreambuf_iterator<char>(file)),
                         std::istreambuf_iterator<char>());
    file.close();

    targets_.clear();

    // Parse seed
    size_t seed_pos = content.find("\"seed\":");
    if (seed_pos != std::string::npos) {
        size_t num_start = content.find_first_of("0123456789", seed_pos);
        size_t num_end = content.find_first_not_of("0123456789", num_start);
        if (num_start != std::string::npos) {
            seed_ = static_cast<uint32_t>(std::stoul(content.substr(num_start, num_end - num_start)));
            rng_.seed(seed_);
        }
    }

    // Parse architecture
    size_t arch_pos = content.find("\"architecture\":");
    if (arch_pos != std::string::npos) {
        is_64bit_ = (content.find("x64", arch_pos) != std::string::npos);
    }

    // Parse pointers section
    size_t ptr_pos = content.find("\"pointers\":");
    if (ptr_pos == std::string::npos) {
        std::cerr << "[PointerEncryptor] Invalid JSON: missing 'pointers' key" << std::endl;
        return false;
    }

    // Simple parsing - look for pointer names and their properties
    // This is a minimal parser for our specific format
    size_t search_start = ptr_pos;
    while (true) {
        // Find next pointer name (e.g., "s_pLocalPlayer")
        size_t name_start = content.find("\"", search_start + 1);
        if (name_start == std::string::npos) break;

        // Check if we've hit the end of pointers section
        size_t brace_pos = content.find("}", search_start);
        if (brace_pos != std::string::npos && brace_pos < name_start) break;

        size_t name_end = content.find("\"", name_start + 1);
        if (name_end == std::string::npos) break;

        std::string name = content.substr(name_start + 1, name_end - name_start - 1);

        // Skip metadata keys
        if (name == "data_rva" || name == "xor_key" || name == "signature" ||
            name == "seed" || name == "version" || name == "architecture" ||
            name == "pointers" || name == "access_sites" || name == "stats") {
            search_start = name_end;
            continue;
        }

        PointerTarget target;
        target.name = name;
        target.found = true;

        // Find the opening brace for this pointer's data
        size_t data_start = content.find("{", name_end);
        if (data_start == std::string::npos) break;

        // Parse data_rva
        size_t rva_pos = content.find("\"data_rva\":", data_start);
        if (rva_pos != std::string::npos) {
            size_t hex_start = content.find("0x", rva_pos);
            if (hex_start != std::string::npos) {
                target.data_rva = std::stoull(content.substr(hex_start + 2, 16), nullptr, 16);
            }
        }

        // Parse xor_key
        size_t key_pos = content.find("\"xor_key\":", data_start);
        if (key_pos != std::string::npos) {
            size_t hex_start = content.find("0x", key_pos);
            if (hex_start != std::string::npos) {
                target.xor_key = std::stoull(content.substr(hex_start + 2, 16), nullptr, 16);
            }
        }

        // Parse signature
        size_t sig_pos = content.find("\"signature\":", data_start);
        if (sig_pos != std::string::npos) {
            size_t sig_start = content.find("\"", sig_pos + 12);
            size_t sig_end = content.find("\"", sig_start + 1);
            if (sig_start != std::string::npos && sig_end != std::string::npos) {
                target.signature = content.substr(sig_start + 1, sig_end - sig_start - 1);
            }
        }

        targets_.push_back(target);

        // Move past this pointer's closing brace
        size_t close_brace = content.find("}", data_start);
        search_start = (close_brace != std::string::npos) ? close_brace : name_end;
    }

    std::cout << "[PointerEncryptor] Imported " << targets_.size()
              << " pointers (seed: " << seed_ << ")" << std::endl;
    return !targets_.empty();
}

// ============================================================================
// Inspection Methods
// ============================================================================

std::vector<AccessSite> PointerEncryptor::get_access_sites_for(uint64_t pointer_rva) const {
    std::vector<AccessSite> result;
    for (const auto& site : access_sites_) {
        if (site.target_rva == pointer_rva) {
            result.push_back(site);
        }
    }
    return result;
}

bool PointerEncryptor::all_sites_patchable() const {
    for (const auto& site : access_sites_) {
        if (!site.patchable) return false;
    }
    return true;
}

float PointerEncryptor::get_coverage() const {
    if (access_sites_.empty()) return 0.0f;

    size_t patchable = 0;
    for (const auto& site : access_sites_) {
        if (site.patchable) patchable++;
    }

    return static_cast<float>(patchable) / static_cast<float>(access_sites_.size());
}

} // namespace Mutator
