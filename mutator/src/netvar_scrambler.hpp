#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <cstdint>
#include <random>
#include <regex>

namespace Mutator {

// Represents a NetVar string that was found and can be scrambled
struct NetVarEntry {
    uint64_t rva;               // RVA in the binary
    std::string original;       // Original string (e.g., "m_iHealth")
    std::string scrambled;      // Scrambled replacement (e.g., "x_aJunkAB")
    bool is_datatable;          // True if DT_* pattern
    bool is_member;             // True if m_* pattern
    bool is_class;              // True if C_* pattern
};

// Result of a scramble operation
struct ScrambleResult {
    size_t total_found = 0;
    size_t datatables_scrambled = 0;
    size_t members_scrambled = 0;
    size_t classes_scrambled = 0;
    size_t failed = 0;
    std::vector<NetVarEntry> entries;
};

class NetVarScrambler {
public:
    NetVarScrambler();
    ~NetVarScrambler();

    // Set the seed for deterministic scrambling
    // CRITICAL: Same seed on client AND server = same scramble mapping
    void set_seed(uint32_t seed);

    // Scan a binary's .rdata for NetVar-related strings
    // Returns all strings matching m_*, DT_*, C_* patterns
    std::vector<NetVarEntry> scan_netvars(
        const std::vector<std::pair<uint64_t, std::string>>& strings) const;

    // Generate scrambled names for all entries
    // Preserves length to avoid breaking section layout
    void generate_scrambled_names(std::vector<NetVarEntry>& entries);

    // Get the mapping table (original -> scrambled)
    // Export this for server synchronization
    std::unordered_map<std::string, std::string> get_mapping() const;

    // Find a mapping with case-insensitive matching
    // Returns empty string if not found
    std::string find_mapping_ignore_case(const std::string& original) const;

    // Load a mapping from external source (for applying to server.dll)
    void load_mapping(const std::unordered_map<std::string, std::string>& mapping);

    // Export mapping to JSON file
    bool export_mapping_json(const std::string& path) const;

    // Import mapping from JSON file
    bool import_mapping_json(const std::string& path);

    // Configure which patterns to scramble
    void set_scramble_datatables(bool enabled) { scramble_datatables_ = enabled; }
    void set_scramble_members(bool enabled) { scramble_members_ = enabled; }
    void set_scramble_classes(bool enabled) { scramble_classes_ = enabled; }

    // Enable chaos mode: 1/3 obfuscated, 1/3 swapped, 1/3 hybrid
    void set_chaos_mode(bool enabled) { chaos_mode_ = enabled; }
    bool is_chaos_mode() const { return chaos_mode_; }

    // Add strings to exclude from scrambling (e.g., critical engine strings)
    void add_exclusion(const std::string& pattern);
    void clear_exclusions();

private:
    enum class ScrambleType {
        OBFUSCATE,  // Random string: m_iHealth -> z_X8kLm9
        SWAP,       // Swap with another real name: m_iHealth -> m_vecOrigin
        HYBRID      // Corrupted real name: m_iHealth -> m_iHea1th
    };

    std::mt19937 rng_;
    uint32_t seed_ = 0;
    bool scramble_datatables_ = true;
    bool scramble_members_ = true;
    bool scramble_classes_ = true;
    bool chaos_mode_ = false;

    std::vector<std::string> exclusions_;
    std::unordered_map<std::string, std::string> mapping_;

    // For swap mode: netvars grouped by type AND length for type-safe swapping
    // Key format: "type:length" e.g., "vec:12" for vectors of length 12
    std::unordered_map<std::string, std::vector<std::string>> netvars_by_type_and_length_;

    // Generate a random alphanumeric string of given length
    std::string generate_random_name(size_t length);

    // Check if string matches any exclusion pattern
    bool is_excluded(const std::string& str) const;

    // Preserve prefix type: DT_ stays DT_, m_ stays m_, etc.
    // But scramble the rest
    std::string scramble_preserving_prefix(const std::string& original);

    // Detect netvar data type from naming convention
    // Returns: "vec", "fl", "int", "bool", "handle", "str", "dt", "class", "other"
    std::string detect_netvar_type(const std::string& name) const;

    // Chaos mode scrambling methods
    ScrambleType pick_scramble_type();
    std::string scramble_swap(const std::string& original);  // Type-aware swap
    std::string scramble_hybrid(const std::string& original); // Random mix of swap/obfuscate

    // Pre-computed swap pairs for true name swapping
    std::unordered_map<std::string, std::string> swap_pairs_;
    bool swap_pairs_generated_ = false;

    // Generate swap pairs before processing (called once)
    void generate_swap_pairs(const std::vector<NetVarEntry>& entries);
};

} // namespace Mutator
