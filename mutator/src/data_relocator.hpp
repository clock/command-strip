#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include <unordered_map>

namespace Mutator {

// Represents a data region to relocate
struct RelocationTarget {
    std::string name;           // "dwLocalPlayer"
    uint64_t old_rva;           // Original RVA in .data
    uint64_t new_rva;           // New RVA after relocation
    size_t size;                // Size of data to relocate
    bool relocated = false;
};

// Represents a code site that references the data
struct CodeReference {
    uint64_t rva;               // RVA of the instruction
    size_t offset_in_instr;     // Byte offset where address appears
    size_t instr_length;        // Total instruction length
    std::string disasm;         // Disassembly for debugging
    bool patched = false;
};

struct RelocationStats {
    size_t targets_relocated = 0;
    size_t references_patched = 0;
    size_t bytes_zeroed = 0;
    size_t new_section_size = 0;
};

// Data Relocator
//
// Moves critical game data (like dwLocalPlayer array) to a new address.
// This breaks external cheats that hardcode known offsets.
//
// How it works:
// 1. Create a new section in the PE file
// 2. Copy target data to the new section
// 3. Patch all code references to use the new address
// 4. Zero out the old data location
//
// External cheats reading the old address get ZERO.
// Game code uses the new address and works fine.
class DataRelocator {
public:
    DataRelocator();
    ~DataRelocator();

    // Configuration
    void set_verbose(bool enabled) { verbose_ = enabled; }
    void set_dry_run(bool enabled) { dry_run_ = enabled; }

    // Add a relocation target
    void add_target(const std::string& name, uint64_t rva, size_t size);

    // Add CS:GO specific targets (dwLocalPlayer, dwEntityList)
    void add_csgo_targets();

    // Scan .text for code references to targets
    bool scan_references(const std::vector<uint8_t>& text_section,
                        uint64_t text_rva,
                        uint64_t image_base);

    // Calculate new section requirements
    size_t calculate_new_section_size() const;

    // Perform the relocation
    // Returns the new section data that should be added to the PE
    bool relocate(std::vector<uint8_t>& text_section,
                  uint64_t text_rva,
                  std::vector<uint8_t>& data_section,
                  uint64_t data_rva,
                  std::vector<uint8_t>& new_section_data,
                  uint64_t new_section_rva,
                  uint64_t image_base);

    // Get results
    const RelocationStats& get_stats() const { return stats_; }
    const std::vector<RelocationTarget>& get_targets() const { return targets_; }
    const std::vector<CodeReference>& get_references() const { return references_; }

private:
    std::vector<RelocationTarget> targets_;
    std::vector<CodeReference> references_;
    RelocationStats stats_;
    bool verbose_ = false;
    bool dry_run_ = false;

    // Find all instructions containing a specific address
    void find_address_references(const std::vector<uint8_t>& text,
                                uint64_t text_rva,
                                uint64_t target_addr,
                                uint64_t image_base);

    // Patch an instruction to use a new address
    bool patch_instruction(std::vector<uint8_t>& text,
                          uint64_t text_rva,
                          CodeReference& ref,
                          uint64_t old_addr,
                          uint64_t new_addr);
};

} // namespace Mutator
