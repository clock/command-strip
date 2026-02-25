#include "netvar_scrambler.hpp"
#include <fstream>
#include <iostream>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <cctype>
#include <unordered_set>

namespace Mutator {

// Helper: convert string to lowercase for case-insensitive matching
static std::string to_lower(const std::string& s) {
    std::string result = s;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return result;
}

// Helper: check if a string looks like a valid netvar name
// Real netvars are alphanumeric + underscores, optionally with array brackets [N]
// They don't contain spaces, colons, or other punctuation
static bool is_valid_netvar_name(const std::string& s) {
    if (s.size() < 3 || s.size() > 64) return false;

    bool in_bracket = false;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];

        if (c == '[') {
            if (in_bracket) return false;  // Nested brackets
            in_bracket = true;
        } else if (c == ']') {
            if (!in_bracket) return false;  // Unmatched bracket
            in_bracket = false;
        } else if (in_bracket) {
            // Inside brackets, only digits allowed
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        } else {
            // Outside brackets: alphanumeric and underscore only
            if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_') {
                return false;
            }
        }
    }

    // Shouldn't end inside a bracket
    if (in_bracket) return false;

    return true;
}

NetVarScrambler::NetVarScrambler() : rng_(std::random_device{}()) {}
NetVarScrambler::~NetVarScrambler() = default;

void NetVarScrambler::set_seed(uint32_t seed) {
    seed_ = seed;
    rng_.seed(seed);
    mapping_.clear();  // Clear existing mapping when seed changes
}

std::vector<NetVarEntry> NetVarScrambler::scan_netvars(
    const std::vector<std::pair<uint64_t, std::string>>& strings) const {

    std::vector<NetVarEntry> results;
    size_t skipped_invalid = 0;

    for (const auto& [rva, str] : strings) {
        if (is_excluded(str)) continue;

        // Validate that this looks like a real netvar name
        // Skip debug strings, format strings, method signatures, etc.
        if (!is_valid_netvar_name(str)) {
            skipped_invalid++;
            continue;
        }

        NetVarEntry entry;
        entry.rva = rva;
        entry.original = str;
        entry.is_datatable = false;
        entry.is_member = false;
        entry.is_class = false;

        // Check for DataTable pattern: DT_*
        // These are RecvTable names like "DT_BaseEntity", "DT_CSPlayer"
        if (str.size() >= 4 && str.substr(0, 3) == "DT_") {
            entry.is_datatable = true;
            if (scramble_datatables_) {
                results.push_back(entry);
            }
        }
        // Check for member variable pattern: m_*
        // These are NetVar property names like "m_iHealth", "m_vecOrigin"
        else if (str.size() >= 3 && str.substr(0, 2) == "m_") {
            entry.is_member = true;
            if (scramble_members_) {
                results.push_back(entry);
            }
        }
        // Check for class name pattern: C_* or CBase*
        // These are client-side class names
        else if (str.size() >= 3 &&
                 (str.substr(0, 2) == "C_" ||
                  (str.size() >= 5 && str.substr(0, 5) == "CBase"))) {
            entry.is_class = true;
            if (scramble_classes_) {
                results.push_back(entry);
            }
        }
    }

    if (skipped_invalid > 0) {
        std::cout << "[NetVarScrambler] Skipped " << skipped_invalid << " invalid strings (debug/format strings)" << std::endl;
    }
    std::cout << "[NetVarScrambler] Found " << results.size() << " valid NetVar strings" << std::endl;
    return results;
}

std::string NetVarScrambler::generate_random_name(size_t length) {
    static const char charset[] =
        "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "0123456789";
    static const size_t charset_size = sizeof(charset) - 1;

    std::string result;
    result.reserve(length);

    std::uniform_int_distribution<size_t> dist(0, charset_size - 1);

    for (size_t i = 0; i < length; ++i) {
        result += charset[dist(rng_)];
    }

    return result;
}

std::string NetVarScrambler::scramble_preserving_prefix(const std::string& original) {
    // Preserve the prefix pattern but randomize the rest
    // This keeps the "type" recognizable for debugging but breaks cheat scanners

    std::string prefix;
    size_t prefix_len = 0;

    if (original.size() >= 3 && original.substr(0, 3) == "DT_") {
        // DT_BaseEntity -> DT_Xk7mQ9pL (preserve DT_)
        // Actually, for maximum breakage, replace DT_ with something else
        prefix = "x_";  // Cheats specifically look for "DT_"
        prefix_len = 3;
    }
    else if (original.size() >= 2 && original.substr(0, 2) == "m_") {
        // m_iHealth -> z_aB3kL9 (replace m_ to break m_ scanners)
        prefix = "z_";
        prefix_len = 2;
    }
    else if (original.size() >= 2 && original.substr(0, 2) == "C_") {
        // C_BasePlayer -> Q_7kLm9xP
        prefix = "Q_";
        prefix_len = 2;
    }
    else if (original.size() >= 5 && original.substr(0, 5) == "CBase") {
        // CBasePlayer -> XBase... (preserve length)
        prefix = "XBas";
        prefix_len = 5;
    }
    else {
        // Unknown pattern, just randomize entirely
        return generate_random_name(original.size());
    }

    // Generate random suffix to fill remaining length
    size_t suffix_len = original.size() - prefix_len;
    if (suffix_len == 0) {
        return prefix;
    }

    return prefix + generate_random_name(suffix_len);
}

std::string NetVarScrambler::detect_netvar_type(const std::string& name) const {
    // Detect data type from Source Engine naming conventions
    // This allows type-safe swapping (vectors with vectors, ints with ints, etc.)

    if (name.size() < 3) return "other";

    // DataTable names
    if (name.substr(0, 3) == "DT_") return "dt";

    // Class names
    if (name.substr(0, 2) == "C_" || (name.size() >= 5 && name.substr(0, 5) == "CBase")) {
        return "class";
    }

    // Member variables - check prefix after m_
    if (name.size() >= 4 && name.substr(0, 2) == "m_") {
        std::string after_m = name.substr(2);

        // Vectors: m_vec*, m_ang* (angles are also 3D)
        if (after_m.size() >= 3 && (after_m.substr(0, 3) == "vec" || after_m.substr(0, 3) == "ang")) {
            return "vec";
        }

        // Floats: m_fl*
        if (after_m.size() >= 2 && after_m.substr(0, 2) == "fl") {
            return "fl";
        }

        // Integers: m_i*, m_n*, m_nNum*, m_iNum*
        if (after_m.size() >= 1 && (after_m[0] == 'i' || after_m[0] == 'n')) {
            return "int";
        }

        // Booleans: m_b*
        if (after_m.size() >= 1 && after_m[0] == 'b') {
            return "bool";
        }

        // Handles: m_h*
        if (after_m.size() >= 1 && after_m[0] == 'h') {
            return "handle";
        }

        // Strings: m_sz*, m_str*, m_isz*, m_psz*
        if (after_m.size() >= 2 && (after_m.substr(0, 2) == "sz" || after_m.substr(0, 2) == "St")) {
            return "str";
        }
        if (after_m.size() >= 3 && (after_m.substr(0, 3) == "isz" || after_m.substr(0, 3) == "psz" || after_m.substr(0, 3) == "str")) {
            return "str";
        }

        // Colors: m_clr*
        if (after_m.size() >= 3 && after_m.substr(0, 3) == "clr") {
            return "clr";
        }
    }

    return "other";
}

NetVarScrambler::ScrambleType NetVarScrambler::pick_scramble_type() {
    std::uniform_int_distribution<int> dist(0, 2);
    int choice = dist(rng_);
    switch (choice) {
        case 0: return ScrambleType::OBFUSCATE;
        case 1: return ScrambleType::SWAP;
        case 2: return ScrambleType::HYBRID;
        default: return ScrambleType::OBFUSCATE;
    }
}

void NetVarScrambler::generate_swap_pairs(const std::vector<NetVarEntry>& entries) {
    // Pre-generate TRUE swap pairs: m_iHealth <-> m_iFlags
    // Group by type AND length, then pair them up
    // Leftovers (odd counts) will be obfuscated instead

    swap_pairs_.clear();

    // Group unique netvar names by type+length
    std::unordered_map<std::string, std::vector<std::string>> groups;
    std::unordered_set<std::string> seen;

    for (const auto& entry : entries) {
        if (seen.count(entry.original)) continue;
        seen.insert(entry.original);

        std::string type = detect_netvar_type(entry.original);
        std::string key = type + ":" + std::to_string(entry.original.size());
        groups[key].push_back(entry.original);
    }

    // Shuffle and pair up each group
    size_t total_pairs = 0;
    size_t total_leftovers = 0;

    for (auto& [key, names] : groups) {
        // Shuffle the group
        std::shuffle(names.begin(), names.end(), rng_);

        // Pair them up: [0]<->[1], [2]<->[3], etc.
        for (size_t i = 0; i + 1 < names.size(); i += 2) {
            swap_pairs_[names[i]] = names[i + 1];
            swap_pairs_[names[i + 1]] = names[i];
            total_pairs++;
        }

        // Odd one out gets no pair (will be obfuscated)
        if (names.size() % 2 == 1) {
            total_leftovers++;
        }
    }

    std::cout << "[NetVarScrambler] Generated " << total_pairs << " swap pairs, "
              << total_leftovers << " leftovers will be obfuscated" << std::endl;

    swap_pairs_generated_ = true;
}

std::string NetVarScrambler::scramble_swap(const std::string& original) {
    // TRUE swap: m_iHealth <-> m_iFlags (real names!)
    // Uses pre-generated swap pairs to ensure consistency

    auto it = swap_pairs_.find(original);
    if (it != swap_pairs_.end()) {
        return it->second;  // Return the swap partner
    }

    // No swap pair available (leftover), fall back to obfuscate
    return scramble_preserving_prefix(original);
}

std::string NetVarScrambler::scramble_hybrid(const std::string& original) {
    // Hybrid mode: randomly choose between swap or obfuscate
    // This creates uncertainty - reverser can't tell which names are real vs garbage

    std::uniform_int_distribution<int> coin(0, 1);

    if (coin(rng_) == 0) {
        // Try to swap with a real name
        std::string swapped = scramble_swap(original);
        // If swap succeeded (returned something different from obfuscate pattern)
        if (swapped.size() >= 2 && swapped.substr(0, 2) != "z_" &&
            swapped.substr(0, 2) != "x_" && swapped.substr(0, 2) != "Q_") {
            return swapped;
        }
    }

    // Obfuscate with random garbage
    return scramble_preserving_prefix(original);
}

void NetVarScrambler::generate_scrambled_names(std::vector<NetVarEntry>& entries) {
    // Reset RNG to seed for deterministic generation
    rng_.seed(seed_);
    mapping_.clear();
    netvars_by_type_and_length_.clear();
    swap_pairs_.clear();
    swap_pairs_generated_ = false;

    std::cout << "[NetVarScrambler] Generating scrambled names (seed: " << seed_ << ")" << std::endl;

    if (chaos_mode_) {
        std::cout << "[NetVarScrambler] CHAOS MODE: 1/3 obfuscated, 1/3 TRUE-swapped, 1/3 mixed" << std::endl;

        // Pre-build the type+length index for type-safe swapping
        // This groups netvars by their data type AND length
        std::unordered_map<std::string, int> type_counts;
        for (const auto& entry : entries) {
            std::string type = detect_netvar_type(entry.original);
            std::string key = type + ":" + std::to_string(entry.original.size());
            netvars_by_type_and_length_[key].push_back(entry.original);
            type_counts[type]++;
        }

        std::cout << "[NetVarScrambler] Type distribution: ";
        for (const auto& [type, count] : type_counts) {
            std::cout << type << "=" << count << " ";
        }
        std::cout << std::endl;

        // Pre-generate TRUE swap pairs (m_iHealth <-> m_iFlags)
        generate_swap_pairs(entries);
    }

    size_t obfuscate_count = 0, swap_count = 0, hybrid_count = 0;

    for (auto& entry : entries) {
        // Check if we already have a mapping for this string
        auto it = mapping_.find(entry.original);
        if (it != mapping_.end()) {
            entry.scrambled = it->second;
            continue;
        }

        // Generate new scrambled name based on mode
        if (chaos_mode_) {
            ScrambleType type = pick_scramble_type();
            switch (type) {
                case ScrambleType::OBFUSCATE:
                    entry.scrambled = scramble_preserving_prefix(entry.original);
                    obfuscate_count++;
                    break;
                case ScrambleType::SWAP:
                    entry.scrambled = scramble_swap(entry.original);
                    swap_count++;
                    break;
                case ScrambleType::HYBRID:
                    entry.scrambled = scramble_hybrid(entry.original);
                    hybrid_count++;
                    break;
            }
        } else {
            entry.scrambled = scramble_preserving_prefix(entry.original);
        }

        // Ensure uniqueness - if collision, regenerate with obfuscate
        int attempts = 0;
        while (attempts < 100) {
            bool collision = false;
            for (const auto& [orig, scram] : mapping_) {
                if (scram == entry.scrambled) {
                    collision = true;
                    break;
                }
            }
            if (!collision) break;
            entry.scrambled = scramble_preserving_prefix(entry.original);
            attempts++;
        }

        // Store in mapping
        mapping_[entry.original] = entry.scrambled;
    }

    std::cout << "[NetVarScrambler] Generated " << mapping_.size() << " unique mappings" << std::endl;
    if (chaos_mode_) {
        std::cout << "[NetVarScrambler] Chaos breakdown: "
                  << obfuscate_count << " obfuscated (z_*), "
                  << swap_count << " TRUE-swapped (real names!), "
                  << hybrid_count << " mixed" << std::endl;
    }
}

std::unordered_map<std::string, std::string> NetVarScrambler::get_mapping() const {
    return mapping_;
}

std::string NetVarScrambler::find_mapping_ignore_case(const std::string& original) const {
    // First try exact match
    auto it = mapping_.find(original);
    if (it != mapping_.end()) {
        return it->second;
    }

    // Then try case-insensitive match (handles DT_World vs DT_WORLD)
    std::string lower_original = to_lower(original);
    for (const auto& [key, value] : mapping_) {
        if (to_lower(key) == lower_original) {
            return value;
        }
    }

    return "";  // Not found
}

void NetVarScrambler::load_mapping(const std::unordered_map<std::string, std::string>& mapping) {
    mapping_ = mapping;
    std::cout << "[NetVarScrambler] Loaded " << mapping_.size() << " mappings" << std::endl;
}

bool NetVarScrambler::export_mapping_json(const std::string& path) const {
    std::ofstream file(path);
    if (!file.is_open()) {
        std::cerr << "[NetVarScrambler] Failed to open file for writing: " << path << std::endl;
        return false;
    }

    // Simple JSON output (no external library needed)
    file << "{\n";
    file << "  \"seed\": " << seed_ << ",\n";
    file << "  \"version\": 1,\n";
    file << "  \"mapping\": {\n";

    size_t count = 0;
    for (const auto& [orig, scram] : mapping_) {
        file << "    \"" << orig << "\": \"" << scram << "\"";
        if (++count < mapping_.size()) {
            file << ",";
        }
        file << "\n";
    }

    file << "  }\n";
    file << "}\n";

    file.close();
    std::cout << "[NetVarScrambler] Exported mapping to: " << path << std::endl;
    return true;
}

bool NetVarScrambler::import_mapping_json(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        std::cerr << "[NetVarScrambler] Failed to open file for reading: " << path << std::endl;
        return false;
    }

    // Simple JSON parsing (no external library)
    // This is a minimal parser - expects the format from export_mapping_json
    std::string content((std::istreambuf_iterator<char>(file)),
                         std::istreambuf_iterator<char>());
    file.close();

    mapping_.clear();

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

    // Parse mapping entries
    // Looking for pattern: "original": "scrambled"
    size_t pos = content.find("\"mapping\":");
    if (pos == std::string::npos) {
        std::cerr << "[NetVarScrambler] Invalid JSON: missing 'mapping' key" << std::endl;
        return false;
    }

    pos = content.find('{', pos);
    if (pos == std::string::npos) return false;

    while (true) {
        // Find next quoted string (key)
        size_t key_start = content.find('"', pos + 1);
        if (key_start == std::string::npos) break;

        size_t key_end = content.find('"', key_start + 1);
        if (key_end == std::string::npos) break;

        std::string key = content.substr(key_start + 1, key_end - key_start - 1);

        // Find colon
        size_t colon = content.find(':', key_end);
        if (colon == std::string::npos) break;

        // Find value
        size_t val_start = content.find('"', colon);
        if (val_start == std::string::npos) break;

        size_t val_end = content.find('"', val_start + 1);
        if (val_end == std::string::npos) break;

        std::string value = content.substr(val_start + 1, val_end - val_start - 1);

        // Skip metadata keys
        if (key != "seed" && key != "version") {
            mapping_[key] = value;
        }

        pos = val_end;

        // Check for end of mapping object
        size_t next_brace = content.find('}', pos);
        size_t next_comma = content.find(',', pos);
        if (next_brace != std::string::npos &&
            (next_comma == std::string::npos || next_brace < next_comma)) {
            break;
        }
    }

    std::cout << "[NetVarScrambler] Imported " << mapping_.size() << " mappings (seed: " << seed_ << ")" << std::endl;
    return !mapping_.empty();
}

void NetVarScrambler::add_exclusion(const std::string& pattern) {
    exclusions_.push_back(pattern);
}

void NetVarScrambler::clear_exclusions() {
    exclusions_.clear();
}

bool NetVarScrambler::is_excluded(const std::string& str) const {
    for (const auto& pattern : exclusions_) {
        // Simple wildcard matching: * matches any sequence
        if (pattern == str) return true;

        // Check if pattern contains wildcard
        size_t wildcard = pattern.find('*');
        if (wildcard != std::string::npos) {
            std::string prefix = pattern.substr(0, wildcard);
            std::string suffix = (wildcard + 1 < pattern.size()) ?
                                  pattern.substr(wildcard + 1) : "";

            bool prefix_match = prefix.empty() ||
                               (str.size() >= prefix.size() &&
                                str.substr(0, prefix.size()) == prefix);
            bool suffix_match = suffix.empty() ||
                               (str.size() >= suffix.size() &&
                                str.substr(str.size() - suffix.size()) == suffix);

            if (prefix_match && suffix_match) return true;
        }
    }
    return false;
}

} // namespace Mutator
