#pragma once

#include <LIEF/PE.hpp>
#include <string>
#include <vector>
#include <memory>
#include <cstdint>
#include <functional>

namespace Mutator {

// Represents a section with mutable content
struct SectionData {
    std::string name;
    uint64_t virtual_address;
    uint32_t virtual_size;
    uint32_t raw_size;
    uint32_t raw_offset;
    uint32_t characteristics;
    std::vector<uint8_t> content;
};

// Callback type for section mutation
using SectionMutator = std::function<bool(SectionData&)>;

class LiefWrapper {
public:
    LiefWrapper();
    ~LiefWrapper();

    // Load a PE binary from disk
    bool load(const std::string& path);

    // Check if binary is loaded
    bool is_loaded() const;

    // Get binary info
    bool is_64bit() const;
    uint64_t image_base() const;
    uint64_t entry_point() const;

    // Section access
    std::vector<std::string> get_section_names() const;
    bool has_section(const std::string& name) const;
    SectionData get_section(const std::string& name) const;

    // Get raw section bytes (mutable reference via copy)
    std::vector<uint8_t> get_section_bytes(const std::string& name) const;

    // Set section bytes (for mutation)
    bool set_section_bytes(const std::string& name, const std::vector<uint8_t>& data);

    // Apply a mutator function to a section
    bool mutate_section(const std::string& name, SectionMutator mutator);

    // Find bytes in section (returns offset from section start, or -1 if not found)
    int64_t find_bytes(const std::string& section_name, const std::vector<uint8_t>& pattern) const;

    // Find all occurrences of a pattern
    std::vector<uint64_t> find_all_bytes(const std::string& section_name, const std::vector<uint8_t>& pattern) const;

    // Patch bytes at a specific RVA
    bool patch_bytes(uint64_t rva, const std::vector<uint8_t>& data);

    // String operations in .rdata
    std::vector<std::pair<uint64_t, std::string>> find_strings(size_t min_length = 4) const;
    bool patch_string(uint64_t rva, const std::string& new_string);

    // Add a new section to the binary
    // Returns the RVA of the new section, or 0 on failure
    uint64_t add_section(const std::string& name,
                         const std::vector<uint8_t>& data,
                         uint32_t characteristics = 0);

    // PE Relocation handling
    // Copy relocations from one RVA range to another
    // This is needed when moving data that contains pointers
    size_t copy_relocations(uint64_t src_rva, uint64_t dst_rva, size_t size);

    // Get count of relocations in a range (for debugging)
    size_t count_relocations_in_range(uint64_t rva, size_t size) const;

    // Set section content, allowing expansion beyond current raw size.
    // LIEF's PE builder will recalculate the layout.
    bool set_section_content_expand(const std::string& name, const std::vector<uint8_t>& data);

    // Direct access to LIEF binary (for relocation iteration, etc.)
    LIEF::PE::Binary* raw_binary();
    const LIEF::PE::Binary* raw_binary() const;

    // Save the modified binary
    bool save(const std::string& output_path);

    // Get the raw bytes of the modified binary
    std::vector<uint8_t> get_build() const;

private:
    std::unique_ptr<LIEF::PE::Binary> binary_;
    std::string loaded_path_;
};

} // namespace Mutator
