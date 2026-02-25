#include "offset_shifter.hpp"
#include <iostream>
#include <iomanip>
#include <cstring>
#include <algorithm>
#include <map>

namespace Mutator {

OffsetShifter::OffsetShifter() = default;
OffsetShifter::~OffsetShifter() = default;

void OffsetShifter::set_padding_size(size_t size) {
    requested_padding_ = size;
}

void OffsetShifter::set_seed(uint32_t seed) {
    seed_ = seed;
    has_seed_ = true;
}

std::vector<uint8_t> OffsetShifter::generate_padding(size_t size) {
    std::vector<uint8_t> padding(size);
    std::mt19937 rng(has_seed_ ? seed_ : std::random_device{}());
    std::uniform_int_distribution<int> dist(0, 255);

    for (size_t i = 0; i < size; ++i) {
        padding[i] = static_cast<uint8_t>(dist(rng));
    }
    return padding;
}

bool OffsetShifter::is_in_section(uint64_t abs_addr, uint64_t section_abs_start, uint64_t section_abs_end) const {
    return abs_addr >= section_abs_start && abs_addr < section_abs_end;
}

bool OffsetShifter::shift_section(LiefWrapper& pe, const std::string& section_name) {
    stats_ = {};

    if (!pe.is_loaded()) {
        std::cerr << "[OffsetShifter] No binary loaded" << std::endl;
        return false;
    }

    if (!pe.has_section(section_name)) {
        std::cerr << "[OffsetShifter] Section not found: " << section_name << std::endl;
        return false;
    }

    SectionData section = pe.get_section(section_name);
    uint64_t image_base = pe.image_base();
    uint64_t section_va = section.virtual_address;
    uint64_t section_size = section.virtual_size;
    uint64_t section_abs_start = image_base + section_va;
    uint64_t section_abs_end = section_abs_start + section_size;

    std::cout << "[OffsetShifter] Target section: " << section_name << std::endl;
    std::cout << "  VA: 0x" << std::hex << section_va << std::endl;
    std::cout << "  Virtual size: 0x" << section_size << std::endl;
    std::cout << "  Raw size: 0x" << section.raw_size << std::endl;
    std::cout << "  Abs range: [0x" << section_abs_start << ", 0x" << section_abs_end << ")" << std::dec << std::endl;

    // Calculate effective padding (page-aligned, minimum 0x1000)
    if (requested_padding_ == 0) {
        std::mt19937 rng(has_seed_ ? (seed_ + 0xDEAD) : std::random_device{}());
        std::uniform_int_distribution<size_t> dist(1, 16);
        effective_padding_ = dist(rng) * 0x1000;
    } else {
        effective_padding_ = (requested_padding_ + 0xFFF) & ~static_cast<size_t>(0xFFF);
    }

    stats_.padding_size = effective_padding_;
    std::cout << "  Padding size: 0x" << std::hex << effective_padding_ << std::dec
              << " (" << effective_padding_ << " bytes)" << std::endl;

    LIEF::PE::Binary* binary = pe.raw_binary();
    if (!binary) {
        std::cerr << "[OffsetShifter] Cannot access raw binary" << std::endl;
        return false;
    }

    if (!binary->has_relocations()) {
        std::cerr << "[OffsetShifter] Binary has no relocation table. Cannot safely shift offsets." << std::endl;
        return false;
    }

    // Find subsequent sections (VA > target section) that need shifting
    // to make room for the target section's virtual_size expansion.
    struct SubSectionInfo {
        std::string name;
        uint64_t va;
        uint64_t vsize;
        uint64_t abs_start;
        uint64_t abs_end;
    };
    std::vector<SubSectionInfo> subsequent_sections;

    for (const auto& sec : binary->sections()) {
        if (sec.virtual_address() > section_va) {
            SubSectionInfo si;
            si.name = sec.name();
            si.va = sec.virtual_address();
            si.vsize = sec.virtual_size();
            si.abs_start = image_base + si.va;
            si.abs_end = si.abs_start + si.vsize;
            subsequent_sections.push_back(si);
        }
    }

    // VA shift for subsequent sections = effective_padding_ (already page-aligned)
    uint64_t va_shift = effective_padding_;

    std::cout << "\n[OffsetShifter] Subsequent sections to shift (" << subsequent_sections.size() << "):" << std::endl;
    for (const auto& si : subsequent_sections) {
        std::cout << "    " << si.name << " VA: 0x" << std::hex << si.va
                  << " -> 0x" << (si.va + va_shift) << " (vsize: 0x" << si.vsize << ")" << std::dec << std::endl;
    }

    // Phase 1: Walk all relocations and categorize references.
    //
    // For each HIGHLOW entry, read the 4-byte absolute address and check:
    //   - Points into target section? -> refs_to_update (shift by effective_padding_)
    //   - Points into a subsequent section? -> refs_to_subsequent (shift by va_shift)
    //   - Points elsewhere? -> skip

    struct RelocRef {
        uint64_t code_rva;       // Where in the binary the reference is
        uint32_t old_abs_addr;   // Current absolute address stored there
        std::string source_section; // Which section contains this reference
    };

    std::vector<RelocRef> refs_to_update;
    std::vector<RelocRef> refs_to_subsequent;

    std::cout << "\n[OffsetShifter] Scanning relocation table..." << std::endl;

    for (const auto& reloc_block : binary->relocations()) {
        uint64_t block_rva = reloc_block.virtual_address();

        for (const auto& entry : reloc_block.entries()) {
            if (entry.type() != LIEF::PE::RELOCATIONS_BASE_TYPES::IMAGE_REL_BASED_HIGHLOW) {
                continue;
            }

            stats_.total_relocations_scanned++;

            uint64_t ref_rva = block_rva + entry.position();

            // Read the 4-byte absolute address at this RVA
            uint32_t abs_addr = 0;
            bool found = false;

            for (const auto& sec : binary->sections()) {
                uint64_t sec_va = sec.virtual_address();
                uint64_t sec_size_raw = sec.sizeof_raw_data();
                uint64_t sec_vsize = sec.virtual_size();
                uint64_t usable_size = std::min(sec_size_raw, sec_vsize);

                if (ref_rva >= sec_va && ref_rva + 4 <= sec_va + usable_size) {
                    auto content = sec.content();
                    size_t offset = static_cast<size_t>(ref_rva - sec_va);
                    if (offset + 4 <= content.size()) {
                        memcpy(&abs_addr, content.data() + offset, 4);
                        found = true;

                        if (is_in_section(abs_addr, section_abs_start, section_abs_end)) {
                            // Reference points into target section
                            RelocRef ref;
                            ref.code_rva = ref_rva;
                            ref.old_abs_addr = abs_addr;
                            ref.source_section = sec.name();
                            refs_to_update.push_back(ref);
                        } else {
                            // Check if it points into a subsequent section
                            bool is_subsequent = false;
                            for (const auto& si : subsequent_sections) {
                                if (is_in_section(abs_addr, si.abs_start, si.abs_end)) {
                                    RelocRef ref;
                                    ref.code_rva = ref_rva;
                                    ref.old_abs_addr = abs_addr;
                                    ref.source_section = sec.name();
                                    refs_to_subsequent.push_back(ref);
                                    is_subsequent = true;
                                    break;
                                }
                            }
                            if (!is_subsequent) {
                                stats_.references_skipped++;
                            }
                        }
                    }
                    break;
                }
            }

            if (!found && verbose_) {
                std::cout << "  WARNING: Could not read address at RVA 0x" << std::hex
                          << ref_rva << std::dec << std::endl;
            }
        }
    }

    // Categorize target section references
    for (const auto& ref : refs_to_update) {
        if (ref.source_section == section_name) {
            stats_.self_references++;
        } else {
            stats_.references_in_data++;
        }
    }
    stats_.refs_to_subsequent = refs_to_subsequent.size();

    std::cout << "\n[OffsetShifter] Relocation scan results:" << std::endl;
    std::cout << "  Total HIGHLOW entries scanned: " << stats_.total_relocations_scanned << std::endl;
    std::cout << "  References pointing into " << section_name << ": " << refs_to_update.size() << std::endl;
    std::cout << "    From other sections (code -> data): " << stats_.references_in_data << std::endl;
    std::cout << "    Self-references (data -> data): " << stats_.self_references << std::endl;
    std::cout << "  References to subsequent sections: " << refs_to_subsequent.size() << std::endl;
    std::cout << "  References to other sections (skipped): " << stats_.references_skipped << std::endl;

    // Virtual size expansion info
    std::cout << "\n[OffsetShifter] Virtual size expansion plan:" << std::endl;
    std::cout << "  " << section_name << " virtual_size: 0x" << std::hex << section_size
              << " -> 0x" << (section_size + effective_padding_) << std::dec << std::endl;
    std::cout << "  Subsequent sections shifted by: 0x" << std::hex << va_shift << std::dec << std::endl;

    if (verbose_) {
        size_t show_count = std::min(refs_to_update.size(), static_cast<size_t>(20));
        std::cout << "\n  First " << show_count << " " << section_name << " references to update:" << std::endl;
        for (size_t i = 0; i < show_count; ++i) {
            const auto& ref = refs_to_update[i];
            uint64_t old_rva = ref.old_abs_addr - image_base;
            uint64_t new_rva = old_rva + effective_padding_;
            std::cout << "    [" << ref.source_section << "] RVA 0x" << std::hex << ref.code_rva
                      << ": 0x" << ref.old_abs_addr << " (RVA 0x" << old_rva
                      << ") -> 0x" << (ref.old_abs_addr + static_cast<uint32_t>(effective_padding_))
                      << " (RVA 0x" << new_rva << ")" << std::dec << std::endl;
        }
        if (refs_to_update.size() > show_count) {
            std::cout << "    ... and " << (refs_to_update.size() - show_count) << " more" << std::endl;
        }
    }

    if (dry_run_) {
        std::cout << "\n[OffsetShifter] DRY RUN - no changes made" << std::endl;
        return true;
    }

    if (refs_to_update.empty()) {
        std::cerr << "[OffsetShifter] No references found to update. Aborting to prevent broken binary." << std::endl;
        return false;
    }

    // Phase 2: Batch-patch all references (target section + subsequent sections).
    // We group patches by the section containing the code_rva, load each section's
    // content once, apply all patches, then write back once. This avoids the O(N*M)
    // cost of per-reference patch_bytes calls (which copy entire section content each time).
    std::cout << "\n[OffsetShifter] Phase 2: Batch-patching " << refs_to_update.size()
              << " " << section_name << " refs + " << refs_to_subsequent.size()
              << " subsequent section refs..." << std::endl;

    // Build a map: section_name -> vector of (offset_in_section, new_abs_addr)
    struct PatchEntry {
        size_t offset;
        uint32_t new_addr;
    };
    std::map<std::string, std::vector<PatchEntry>> patches_by_section;

    // Target section references: add effective_padding_
    for (const auto& ref : refs_to_update) {
        uint32_t new_abs_addr = ref.old_abs_addr + static_cast<uint32_t>(effective_padding_);
        // Find which section contains this code_rva
        for (const auto& sec : binary->sections()) {
            uint64_t sec_va = sec.virtual_address();
            uint64_t sec_raw = sec.sizeof_raw_data();
            if (ref.code_rva >= sec_va && ref.code_rva + 4 <= sec_va + sec_raw) {
                size_t offset = static_cast<size_t>(ref.code_rva - sec_va);
                patches_by_section[sec.name()].push_back({offset, new_abs_addr});
                break;
            }
        }
    }

    // Subsequent section references: add va_shift
    for (const auto& ref : refs_to_subsequent) {
        uint32_t new_abs_addr = ref.old_abs_addr + static_cast<uint32_t>(va_shift);
        for (const auto& sec : binary->sections()) {
            uint64_t sec_va = sec.virtual_address();
            uint64_t sec_raw = sec.sizeof_raw_data();
            if (ref.code_rva >= sec_va && ref.code_rva + 4 <= sec_va + sec_raw) {
                size_t offset = static_cast<size_t>(ref.code_rva - sec_va);
                patches_by_section[sec.name()].push_back({offset, new_abs_addr});
                break;
            }
        }
    }

    // Apply patches section by section
    size_t total_patched = 0;
    for (auto& [sec_name, patches] : patches_by_section) {
        LIEF::PE::Section* sec = binary->get_section(sec_name);
        if (!sec) {
            std::cerr << "[OffsetShifter] ERROR: Section not found for patching: " << sec_name << std::endl;
            return false;
        }

        auto content = sec->content();
        std::vector<uint8_t> buf(content.begin(), content.end());

        for (const auto& patch : patches) {
            if (patch.offset + 4 > buf.size()) {
                std::cerr << "[OffsetShifter] ERROR: Patch offset 0x" << std::hex << patch.offset
                          << " out of bounds in " << sec_name << " (size 0x" << buf.size() << ")" << std::dec << std::endl;
                return false;
            }
            memcpy(buf.data() + patch.offset, &patch.new_addr, 4);
        }

        sec->content(buf);
        std::cout << "  " << sec_name << ": " << patches.size() << " patches applied" << std::endl;
        total_patched += patches.size();
    }
    std::cout << "  Total: " << total_patched << " patches" << std::endl;

    // Phase 3: Prepend padding to the section content
    std::cout << "\n[OffsetShifter] Phase 3: Prepending 0x" << std::hex << effective_padding_
              << std::dec << " bytes of padding to " << section_name << "..." << std::endl;

    std::vector<uint8_t> padding = generate_padding(effective_padding_);
    std::vector<uint8_t> original_content = pe.get_section_bytes(section_name);

    std::vector<uint8_t> new_content;
    new_content.reserve(padding.size() + original_content.size());
    new_content.insert(new_content.end(), padding.begin(), padding.end());
    new_content.insert(new_content.end(), original_content.begin(), original_content.end());

    if (!pe.set_section_content_expand(section_name, new_content)) {
        std::cerr << "[OffsetShifter] ERROR: Failed to expand section content" << std::endl;
        return false;
    }
    std::cout << "  Section content: " << original_content.size() << " -> " << new_content.size() << " bytes" << std::endl;

    // Phase 4: Expand target section virtual_size to accommodate shifted BSS.
    // BSS (uninitialized data) lives beyond raw content within virtual_size.
    // When we prepend padding, BSS variables shift forward by padding_size,
    // so we need virtual_size to grow by the same amount.
    {
        LIEF::PE::Section* target = binary->get_section(section_name);
        uint32_t old_vsize = target->virtual_size();
        uint32_t new_vsize = old_vsize + static_cast<uint32_t>(effective_padding_);
        target->virtual_size(new_vsize);
        std::cout << "\n[OffsetShifter] Phase 4: Expanded " << section_name << " virtual_size: 0x"
                  << std::hex << old_vsize << " -> 0x" << new_vsize << std::dec << std::endl;
    }

    // Phase 5: Shift subsequent section VAs forward to make room for
    // the expanded virtual_size (avoids section overlap).
    std::cout << "\n[OffsetShifter] Phase 5: Shifting subsequent section VAs by 0x"
              << std::hex << va_shift << std::dec << "..." << std::endl;

    for (const auto& si : subsequent_sections) {
        LIEF::PE::Section* sec = binary->get_section(si.name);
        if (sec) {
            sec->virtual_address(static_cast<uint32_t>(si.va + va_shift));
            std::cout << "  " << si.name << ": 0x" << std::hex << si.va
                      << " -> 0x" << (si.va + va_shift) << std::dec << std::endl;
        }
    }

    // Phase 6: Update relocation table blocks whose page RVAs fall within
    // subsequent sections. Since those sections moved, the block RVAs must too.
    {
        size_t blocks_shifted = 0;
        for (auto& reloc_block : binary->relocations()) {
            uint64_t block_rva = reloc_block.virtual_address();
            for (const auto& si : subsequent_sections) {
                // Use stored OLD VA from before the shift
                if (block_rva >= si.va && block_rva < si.va + si.vsize) {
                    reloc_block.virtual_address(static_cast<uint32_t>(block_rva + va_shift));
                    blocks_shifted++;
                    break;
                }
            }
        }
        std::cout << "\n[OffsetShifter] Phase 6: Shifted " << blocks_shifted << " relocation table blocks" << std::endl;
    }

    // Phase 7: Update PE data directory entries that reference subsequent sections.
    // These include TLS directory, load config, guard CF function table, etc.
    {
        size_t dirs_updated = 0;
        for (LIEF::PE::DataDirectory& dd : binary->data_directories()) {
            uint32_t dd_rva = dd.RVA();
            if (dd_rva == 0) continue;
            for (const auto& si : subsequent_sections) {
                if (dd_rva >= si.va && dd_rva < si.va + si.vsize) {
                    dd.RVA(static_cast<uint32_t>(dd_rva + va_shift));
                    dirs_updated++;
                    break;
                }
            }
        }
        std::cout << "[OffsetShifter] Phase 7: Updated " << dirs_updated << " data directory entries" << std::endl;
    }

    // Phase 8: Update SizeOfImage in optional header to reflect the expanded layout.
    {
        uint32_t old_size = binary->optional_header().sizeof_image();
        uint32_t new_size = old_size + static_cast<uint32_t>(va_shift);
        binary->optional_header().sizeof_image(new_size);
        std::cout << "[OffsetShifter] Phase 8: SizeOfImage: 0x" << std::hex << old_size
                  << " -> 0x" << new_size << std::dec << std::endl;
    }

    // Phase 9: Verification
    auto verify_section = pe.get_section(section_name);
    std::cout << "\n[OffsetShifter] Post-shift verification:" << std::endl;
    std::cout << "  Section VA: 0x" << std::hex << verify_section.virtual_address << std::endl;
    std::cout << "  Section virtual size: 0x" << verify_section.virtual_size << std::endl;
    std::cout << "  Section raw size: 0x" << verify_section.raw_size << std::dec << std::endl;

    std::cout << "\n[OffsetShifter] SUCCESS! All " << section_name << " offsets shifted by 0x"
              << std::hex << effective_padding_ << std::dec << std::endl;
    std::cout << "  " << refs_to_update.size() << " " << section_name << " references updated" << std::endl;
    std::cout << "  " << refs_to_subsequent.size() << " subsequent section references updated" << std::endl;
    std::cout << "  " << subsequent_sections.size() << " subsequent sections shifted" << std::endl;
    std::cout << "  External cheats using old hazedumper offsets will read garbage." << std::endl;
    std::cout << "  Game code references are updated via relocation table." << std::endl;

    return true;
}

} // namespace Mutator
