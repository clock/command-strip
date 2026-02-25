#include "lief_wrapper.hpp"
#include <iostream>
#include <algorithm>
#include <cstring>

namespace Mutator {

LiefWrapper::LiefWrapper() = default;
LiefWrapper::~LiefWrapper() = default;

bool LiefWrapper::load(const std::string& path) {
    try {
        binary_ = LIEF::PE::Parser::parse(path);
        if (!binary_) {
            std::cerr << "[LiefWrapper] Failed to parse: " << path << std::endl;
            return false;
        }
        loaded_path_ = path;
        std::cout << "[LiefWrapper] Loaded: " << path << std::endl;
        std::cout << "[LiefWrapper] Architecture: " << (is_64bit() ? "x64" : "x86") << std::endl;
        std::cout << "[LiefWrapper] Sections: " << binary_->sections().size() << std::endl;
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[LiefWrapper] Exception: " << e.what() << std::endl;
        return false;
    }
}

bool LiefWrapper::is_loaded() const {
    return binary_ != nullptr;
}

bool LiefWrapper::is_64bit() const {
    if (!binary_) return false;
    return binary_->header().machine() == LIEF::PE::MACHINE_TYPES::IMAGE_FILE_MACHINE_AMD64;
}

uint64_t LiefWrapper::image_base() const {
    if (!binary_) return 0;
    return binary_->optional_header().imagebase();
}

uint64_t LiefWrapper::entry_point() const {
    if (!binary_) return 0;
    return binary_->optional_header().addressof_entrypoint();
}

std::vector<std::string> LiefWrapper::get_section_names() const {
    std::vector<std::string> names;
    if (!binary_) return names;

    for (const auto& section : binary_->sections()) {
        names.push_back(section.name());
    }
    return names;
}

bool LiefWrapper::has_section(const std::string& name) const {
    if (!binary_) return false;
    return binary_->get_section(name) != nullptr;
}

SectionData LiefWrapper::get_section(const std::string& name) const {
    SectionData data{};
    if (!binary_) return data;

    const LIEF::PE::Section* section = binary_->get_section(name);
    if (!section) return data;

    data.name = section->name();
    data.virtual_address = section->virtual_address();
    data.virtual_size = section->virtual_size();
    data.raw_size = section->sizeof_raw_data();
    data.raw_offset = section->pointerto_raw_data();
    data.characteristics = section->characteristics();

    auto content = section->content();
    data.content.assign(content.begin(), content.end());

    return data;
}

std::vector<uint8_t> LiefWrapper::get_section_bytes(const std::string& name) const {
    if (!binary_) return {};

    const LIEF::PE::Section* section = binary_->get_section(name);
    if (!section) return {};

    auto content = section->content();
    return std::vector<uint8_t>(content.begin(), content.end());
}

bool LiefWrapper::set_section_bytes(const std::string& name, const std::vector<uint8_t>& data) {
    if (!binary_) return false;

    LIEF::PE::Section* section = binary_->get_section(name);
    if (!section) {
        std::cerr << "[LiefWrapper] Section not found: " << name << std::endl;
        return false;
    }

    // Check size constraints
    if (data.size() > section->sizeof_raw_data()) {
        std::cerr << "[LiefWrapper] Data too large for section " << name
                  << " (have " << data.size() << ", max " << section->sizeof_raw_data() << ")" << std::endl;
        return false;
    }

    section->content(data);
    return true;
}

bool LiefWrapper::mutate_section(const std::string& name, SectionMutator mutator) {
    SectionData section_data = get_section(name);
    if (section_data.content.empty()) {
        std::cerr << "[LiefWrapper] Failed to get section: " << name << std::endl;
        return false;
    }

    // Apply the mutator
    if (!mutator(section_data)) {
        std::cerr << "[LiefWrapper] Mutator failed for section: " << name << std::endl;
        return false;
    }

    // Write back the modified content
    return set_section_bytes(name, section_data.content);
}

int64_t LiefWrapper::find_bytes(const std::string& section_name, const std::vector<uint8_t>& pattern) const {
    std::vector<uint8_t> content = get_section_bytes(section_name);
    if (content.empty() || pattern.empty()) return -1;

    auto it = std::search(content.begin(), content.end(), pattern.begin(), pattern.end());
    if (it == content.end()) return -1;

    return std::distance(content.begin(), it);
}

std::vector<uint64_t> LiefWrapper::find_all_bytes(const std::string& section_name,
                                                   const std::vector<uint8_t>& pattern) const {
    std::vector<uint64_t> results;
    std::vector<uint8_t> content = get_section_bytes(section_name);
    if (content.empty() || pattern.empty()) return results;

    auto it = content.begin();
    while (it != content.end()) {
        it = std::search(it, content.end(), pattern.begin(), pattern.end());
        if (it != content.end()) {
            results.push_back(std::distance(content.begin(), it));
            ++it;
        }
    }

    return results;
}

bool LiefWrapper::patch_bytes(uint64_t rva, const std::vector<uint8_t>& data) {
    if (!binary_ || data.empty()) return false;

    // Find which section contains this RVA
    for (auto& section : binary_->sections()) {
        uint64_t section_start = section.virtual_address();
        uint64_t section_end = section_start + section.virtual_size();

        if (rva >= section_start && rva < section_end) {
            // Calculate offset within section
            size_t offset = static_cast<size_t>(rva - section_start);

            // Get current content
            auto content = section.content();
            std::vector<uint8_t> new_content(content.begin(), content.end());

            // Check bounds
            if (offset + data.size() > new_content.size()) {
                std::cerr << "[LiefWrapper] Patch exceeds section bounds" << std::endl;
                return false;
            }

            // Apply patch
            std::memcpy(new_content.data() + offset, data.data(), data.size());
            section.content(new_content);
            return true;
        }
    }

    std::cerr << "[LiefWrapper] RVA 0x" << std::hex << rva << " not found in any section" << std::endl;
    return false;
}

std::vector<std::pair<uint64_t, std::string>> LiefWrapper::find_strings(size_t min_length) const {
    std::vector<std::pair<uint64_t, std::string>> results;
    if (!binary_) return results;

    // Search in all data sections (not just .rdata)
    // Strings can be in .rdata, .data, _RDATA, .rodata, etc.
    std::vector<std::string> sections_to_search = {
        ".rdata", ".rodata", ".data", "_RDATA"
    };

    for (const auto& section_name : sections_to_search) {
        const LIEF::PE::Section* section = binary_->get_section(section_name);
        if (!section) continue;

        auto content = section->content();
        uint64_t section_rva = section->virtual_address();

        std::string current_string;
        size_t string_start = 0;

        for (size_t i = 0; i < content.size(); ++i) {
            uint8_t c = content[i];

            if (c >= 0x20 && c < 0x7F) {
                // Printable ASCII
                if (current_string.empty()) {
                    string_start = i;
                }
                current_string += static_cast<char>(c);
            } else if (c == 0 && current_string.size() >= min_length) {
                // Null terminator - end of string
                results.emplace_back(section_rva + string_start, current_string);
                current_string.clear();
            } else {
                // Non-printable - reset
                current_string.clear();
            }
        }
    }

    return results;
}

bool LiefWrapper::patch_string(uint64_t rva, const std::string& new_string) {
    std::vector<uint8_t> data(new_string.begin(), new_string.end());
    data.push_back(0); // Null terminator
    return patch_bytes(rva, data);
}

uint64_t LiefWrapper::add_section(const std::string& name,
                                   const std::vector<uint8_t>& data,
                                   uint32_t characteristics) {
    if (!binary_) {
        std::cerr << "[LiefWrapper] No binary loaded" << std::endl;
        return 0;
    }

    try {
        LIEF::PE::Section new_section;
        new_section.name(name);
        new_section.content(data);

        // Default characteristics: readable, initialized data
        // IMAGE_SCN_MEM_READ = 0x40000000
        // IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
        if (characteristics == 0) {
            characteristics = 0x40000040;  // MEM_READ | CNT_INITIALIZED_DATA
        }
        new_section.characteristics(characteristics);

        // Add the section - LIEF will handle alignment and placement
        LIEF::PE::Section* added = binary_->add_section(new_section);
        if (!added) {
            std::cerr << "[LiefWrapper] add_section returned null" << std::endl;
            return 0;
        }

        std::cout << "[LiefWrapper] Added section '" << name << "' at RVA 0x"
                  << std::hex << added->virtual_address() << std::dec
                  << " (" << data.size() << " bytes)" << std::endl;

        return added->virtual_address();
    } catch (const std::exception& e) {
        std::cerr << "[LiefWrapper] Failed to add section: " << e.what() << std::endl;
        return 0;
    }
}

size_t LiefWrapper::count_relocations_in_range(uint64_t rva, size_t size) const {
    if (!binary_) return 0;

    size_t count = 0;
    uint64_t range_end = rva + size;

    // Iterate through all relocation blocks
    if (binary_->has_relocations()) {
        for (const auto& reloc_block : binary_->relocations()) {
            uint64_t block_rva = reloc_block.virtual_address();

            for (const auto& entry : reloc_block.entries()) {
                uint64_t entry_rva = block_rva + entry.position();

                if (entry_rva >= rva && entry_rva < range_end) {
                    count++;
                }
            }
        }
    }

    return count;
}

size_t LiefWrapper::copy_relocations(uint64_t src_rva, uint64_t dst_rva, size_t size) {
    if (!binary_) return 0;

    size_t copied = 0;
    uint64_t src_end = src_rva + size;
    int64_t delta = static_cast<int64_t>(dst_rva) - static_cast<int64_t>(src_rva);

    std::cout << "[LiefWrapper] Copying relocations from 0x" << std::hex << src_rva
              << " to 0x" << dst_rva << " (delta: " << delta << ")" << std::dec << std::endl;

    // Collect entries to add (we'll add them to new/existing blocks after iteration)
    // Store as pair of (new_rva, relocation_type)
    struct RelocInfo {
        uint64_t rva;
        LIEF::PE::RELOCATIONS_BASE_TYPES type;
    };
    std::vector<RelocInfo> new_entries;

    if (binary_->has_relocations()) {
        for (const auto& reloc_block : binary_->relocations()) {
            uint64_t block_rva = reloc_block.virtual_address();

            for (const auto& entry : reloc_block.entries()) {
                uint64_t entry_rva = block_rva + entry.position();

                // Check if this entry is in our source range
                if (entry_rva >= src_rva && entry_rva < src_end) {
                    // Calculate new RVA for this entry
                    uint64_t new_entry_rva = entry_rva + delta;
                    new_entries.push_back({new_entry_rva, entry.type()});
                    copied++;

                    std::cout << "  Found relocation at 0x" << std::hex << entry_rva
                              << " -> adding at 0x" << new_entry_rva << std::dec << std::endl;
                }
            }
        }
    }

    // Now add the new entries
    // LIEF organizes relocations into 4KB blocks based on page alignment
    for (const auto& info : new_entries) {
        // Find or create the appropriate relocation block
        uint64_t block_base = info.rva & ~0xFFFULL;  // Page-align (4KB)
        uint16_t offset = static_cast<uint16_t>(info.rva & 0xFFF);

        // Try to find existing block
        LIEF::PE::Relocation* target_block = nullptr;
        for (auto& reloc_block : binary_->relocations()) {
            if (reloc_block.virtual_address() == block_base) {
                target_block = &reloc_block;
                break;
            }
        }

        if (target_block) {
            // Add entry to existing block
            LIEF::PE::RelocationEntry new_entry(offset, info.type);
            target_block->add_entry(new_entry);
        } else {
            // Create new relocation block
            LIEF::PE::Relocation new_block;
            new_block.virtual_address(static_cast<uint32_t>(block_base));
            LIEF::PE::RelocationEntry new_entry(offset, info.type);
            new_block.add_entry(new_entry);
            binary_->add_relocation(new_block);
        }
    }

    std::cout << "[LiefWrapper] Copied " << copied << " relocation entries" << std::endl;
    return copied;
}

bool LiefWrapper::set_section_content_expand(const std::string& name, const std::vector<uint8_t>& data) {
    if (!binary_) return false;

    LIEF::PE::Section* section = binary_->get_section(name);
    if (!section) {
        std::cerr << "[LiefWrapper] Section not found: " << name << std::endl;
        return false;
    }

    // Set content directly - LIEF's builder will recalculate raw size and layout
    section->content(data);

    // Update virtual size to match new content if it grew
    if (data.size() > section->virtual_size()) {
        section->virtual_size(static_cast<uint32_t>(data.size()));
    }

    std::cout << "[LiefWrapper] Expanded section '" << name << "' to "
              << data.size() << " bytes" << std::endl;
    return true;
}

LIEF::PE::Binary* LiefWrapper::raw_binary() {
    return binary_.get();
}

const LIEF::PE::Binary* LiefWrapper::raw_binary() const {
    return binary_.get();
}

bool LiefWrapper::save(const std::string& output_path) {
    if (!binary_) {
        std::cerr << "[LiefWrapper] No binary loaded" << std::endl;
        return false;
    }

    try {
        LIEF::PE::Builder builder(*binary_);
        builder.build();
        builder.write(output_path);
        std::cout << "[LiefWrapper] Saved to: " << output_path << std::endl;
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[LiefWrapper] Save failed: " << e.what() << std::endl;
        return false;
    }
}

std::vector<uint8_t> LiefWrapper::get_build() const {
    if (!binary_) return {};

    try {
        LIEF::PE::Builder builder(*const_cast<LIEF::PE::Binary*>(binary_.get()));
        builder.build();
        return builder.get_build();
    } catch (const std::exception& e) {
        std::cerr << "[LiefWrapper] Build failed: " << e.what() << std::endl;
        return {};
    }
}

} // namespace Mutator
