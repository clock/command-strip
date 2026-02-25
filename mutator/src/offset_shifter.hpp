#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include <random>

#include "lief_wrapper.hpp"

namespace Mutator {

struct ShiftStats {
    size_t padding_size = 0;
    size_t total_relocations_scanned = 0;
    size_t references_in_data = 0;     // Code -> .data references updated
    size_t self_references = 0;         // .data -> .data references updated
    size_t references_skipped = 0;      // References to other sections (not shifted)
    size_t refs_to_subsequent = 0;      // References to subsequent sections (shifted)
};

class OffsetShifter {
public:
    OffsetShifter();
    ~OffsetShifter();

    // Configuration
    void set_padding_size(size_t size);   // Must be > 0, will be page-aligned
    void set_seed(uint32_t seed);
    void set_verbose(bool enabled) { verbose_ = enabled; }
    void set_dry_run(bool enabled) { dry_run_ = enabled; }

    // Main operation: pad the target section and update all relocation references
    // Returns false on error
    bool shift_section(LiefWrapper& pe, const std::string& section_name = ".data");

    // Results
    const ShiftStats& get_stats() const { return stats_; }
    size_t get_effective_padding() const { return effective_padding_; }

private:
    size_t requested_padding_ = 0;
    size_t effective_padding_ = 0;  // After page alignment
    uint32_t seed_ = 0;
    bool has_seed_ = false;
    bool verbose_ = false;
    bool dry_run_ = false;
    ShiftStats stats_;

    // Generate random padding bytes
    std::vector<uint8_t> generate_padding(size_t size);

    // Check if an absolute address falls within a section's VA range
    bool is_in_section(uint64_t abs_addr, uint64_t section_abs_start, uint64_t section_abs_end) const;
};

} // namespace Mutator
