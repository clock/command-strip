#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <cstdint>
#include <random>

namespace Mutator {

// Represents a global pointer to be encrypted
struct PointerTarget {
    std::string name;           // e.g., "s_pLocalPlayer"
    std::string signature;      // Byte pattern to find references (e.g., "A1 ?? ?? ?? ??")
    uint64_t data_rva = 0;      // RVA of pointer in .data section (discovered)
    uint64_t xor_key = 0;       // Generated XOR key
    bool found = false;         // Whether pointer was located
};

// Represents an instruction that accesses a global pointer
struct AccessSite {
    uint64_t rva;               // RVA of the instruction in .text
    size_t length;              // Original instruction length
    std::string disasm;         // Disassembly for debugging
    uint64_t target_rva;        // RVA being accessed (the pointer location)

    // Patching info
    bool patchable = false;     // Can we safely patch this site?
    std::string patch_strategy; // "inline_xor32", "inline_xor64", "trampoline", "skip"
    size_t available_space = 0; // Extra bytes available (from NOPs, etc.)
};

// Statistics for encryption pass
struct EncryptionStats {
    size_t pointers_found = 0;
    size_t pointers_encrypted = 0;
    size_t access_sites_found = 0;
    size_t access_sites_patched = 0;
    size_t access_sites_skipped = 0;
    size_t bytes_modified = 0;
    size_t trampolines_created = 0;
};

class PointerEncryptor {
public:
    PointerEncryptor();
    ~PointerEncryptor();

    // Configuration
    void set_seed(uint32_t seed);
    void set_dry_run(bool enabled);
    void set_verbose(bool enabled);

    // Initialize for 32-bit or 64-bit binary
    void set_architecture(bool is_64bit);

    // Register pointers to encrypt
    void add_target(const PointerTarget& target);

    // Load predefined CS:GO targets (uses signature scanning - less precise)
    void load_csgo_targets();

    // Load CS:GO targets from hazedumper offsets (exact RVAs - precise!)
    void load_csgo_offsets_hazedumper();

    // Clear all targets
    void clear_targets();

    // =========================================================================
    // Main Operations (call in order)
    // =========================================================================

    // Phase 1: Scan binary for pointer locations and all access sites
    bool scan(const std::vector<uint8_t>& text_section,
              uint64_t text_rva,
              uint64_t image_base);

    // Phase 2: Generate XOR keys for all found pointers
    void generate_keys();

    // Phase 3: Encrypt pointer values in .data section
    bool encrypt_pointers(std::vector<uint8_t>& data_section,
                          uint64_t data_rva);

    // Phase 4: Patch access sites with XOR decryption
    bool patch_access_sites(std::vector<uint8_t>& text_section,
                            uint64_t text_rva);

    // =========================================================================
    // Export/Import for multi-binary synchronization
    // =========================================================================
    bool export_mapping_json(const std::string& path) const;
    bool import_mapping_json(const std::string& path);

    // =========================================================================
    // Results and Inspection
    // =========================================================================
    const EncryptionStats& get_stats() const { return stats_; }
    const std::vector<PointerTarget>& get_targets() const { return targets_; }
    const std::vector<AccessSite>& get_access_sites() const { return access_sites_; }

    // Get access sites for a specific pointer
    std::vector<AccessSite> get_access_sites_for(uint64_t pointer_rva) const;

    // Check if all access sites are patchable
    bool all_sites_patchable() const;

    // Get coverage percentage (patchable / total)
    float get_coverage() const;

private:
    std::mt19937_64 rng_;
    uint32_t seed_ = 0;
    bool dry_run_ = false;
    bool verbose_ = false;
    bool is_64bit_ = true;
    uint64_t image_base_ = 0;

    std::vector<PointerTarget> targets_;
    std::vector<AccessSite> access_sites_;
    EncryptionStats stats_;

    // =========================================================================
    // Internal Implementation
    // =========================================================================

    // Find all instructions that reference a specific .data address
    void find_references_to_address(
        const std::vector<uint8_t>& text_section,
        uint64_t text_rva,
        uint64_t target_address);

    // Analyze a single instruction to determine if it accesses our target
    bool analyze_instruction_for_pointer_access(
        const uint8_t* code,
        size_t code_size,
        uint64_t instruction_rva,
        uint64_t target_data_rva,
        AccessSite& out);

    // Determine patching strategy for an access site
    void determine_patch_strategy(AccessSite& site);

    // Check for available space after instruction (NOPs, etc.)
    size_t check_available_space(
        const std::vector<uint8_t>& text_section,
        size_t offset,
        size_t max_check);

    // Generate XOR patch bytes for different strategies
    std::vector<uint8_t> generate_inline_xor32_patch(
        const AccessSite& site,
        uint32_t key,
        const std::vector<uint8_t>& original_bytes);

    std::vector<uint8_t> generate_inline_xor64_patch(
        const AccessSite& site,
        uint64_t key,
        const std::vector<uint8_t>& original_bytes);

    // Pattern matching helpers
    bool match_signature(
        const std::vector<uint8_t>& data,
        size_t offset,
        const std::string& signature) const;

    std::vector<size_t> find_all_signature_matches(
        const std::vector<uint8_t>& data,
        const std::string& signature) const;

    // Parse signature string like "A1 ?? ?? ?? ??" into bytes and mask
    bool parse_signature(
        const std::string& sig,
        std::vector<uint8_t>& bytes,
        std::vector<bool>& mask) const;
};

} // namespace Mutator
