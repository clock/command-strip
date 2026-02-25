#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include <optional>

namespace Mutator {

// A hazedumper signature pattern used by external tools to find offsets
struct HazedumperSignature {
    std::string name;           // "dwLocalPlayer"
    std::string pattern;        // "8D 34 85 ? ? ? ? 89 15"
    std::string module;         // "client.dll"
    uint64_t found_rva = 0;     // RVA where pattern was found
    bool found = false;
};

// Statistics for signature breaking
struct SignatureBreakerStats {
    size_t signatures_loaded = 0;
    size_t signatures_found = 0;
    size_t signatures_broken = 0;
    size_t bytes_modified = 0;
};

// Signature Breaker
//
// Finds hazedumper patterns in the binary and modifies them so external
// tools can't locate the offsets. This is a defense against offset dumpers.
//
// Approach: Insert NOPs or equivalent instructions to break byte patterns
// without changing program logic.
class SignatureBreaker {
public:
    SignatureBreaker();
    ~SignatureBreaker();

    // Configuration
    void set_verbose(bool enabled) { verbose_ = enabled; }
    void set_dry_run(bool enabled) { dry_run_ = enabled; }

    // Load signatures from config.json format
    bool load_signatures_from_config(const std::string& config_path);

    // Manually add a signature to break
    void add_signature(const HazedumperSignature& sig);

    // Find all signatures in the .text section
    bool scan(const std::vector<uint8_t>& text_section, uint64_t text_rva);

    // Break found signatures by inserting NOPs or instruction transforms
    // Returns number of signatures successfully broken
    size_t break_signatures(std::vector<uint8_t>& text_section, uint64_t text_rva);

    // Get statistics
    const SignatureBreakerStats& get_stats() const { return stats_; }

    // Get found signatures
    const std::vector<HazedumperSignature>& get_signatures() const { return signatures_; }

private:
    std::vector<HazedumperSignature> signatures_;
    SignatureBreakerStats stats_;
    bool verbose_ = false;
    bool dry_run_ = false;

    // Parse a signature pattern string into bytes and mask
    bool parse_pattern(const std::string& pattern,
                       std::vector<uint8_t>& bytes,
                       std::vector<bool>& mask) const;

    // Find a pattern in data
    std::optional<size_t> find_pattern(const std::vector<uint8_t>& data,
                                       const std::string& pattern) const;

    // Break a signature by modifying surrounding bytes
    bool break_single_signature(std::vector<uint8_t>& data,
                               HazedumperSignature& sig,
                               uint64_t data_rva);
};

} // namespace Mutator
