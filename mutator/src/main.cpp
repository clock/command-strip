#include <iostream>
#include <string>
#include <filesystem>
#include <fstream>
#include <cstdlib>

#include "lief_wrapper.hpp"
#include "zydis_mutator.hpp"
#include "netvar_scrambler.hpp"
#include "offset_shifter.hpp"

namespace fs = std::filesystem;

void print_usage(const char* program) {
    std::cout << "Command Strip Mutator Tool v0.2\n"
              << "================================\n\n"
              << "Usage: " << program << " <input_binary> [options]\n\n"
              << "General Options:\n"
              << "  -o <output>         Output file path (default: <input>_mutated.<ext>)\n"
              << "  -s <seed>           Random seed for deterministic mutation\n"
              << "  -h, --help          Show this help message\n\n"
              << "Analysis Options:\n"
              << "  --info              Show binary info without mutating\n"
              << "  --strings           List ALL strings in .rdata section\n"
              << "  --netvars           List NetVar strings (m_*, DT_*, C_*) only\n\n"
              << "Instruction Mutation:\n"
              << "  --mutate-text       Mutate .text section instructions (default: on)\n"
              << "  --no-mutate-text    Skip instruction mutation\n"
              << "  -p <prob>           Mutation probability 0.0-1.0 (default: 1.0)\n\n"
              << "NetVar Scrambling (breaks cheat NetVar managers):\n"
              << "  --scramble-netvars  Scramble m_*, DT_*, C_* strings in .rdata\n"
              << "  --scramble-dt       Scramble DT_* (DataTable names) only\n"
              << "  --scramble-members  Scramble m_* (member variables) only\n"
              << "  --chaos             CHAOS MODE: 1/3 obfuscated, 1/3 type-swapped, 1/3 mixed\n"
              << "                      - Obfuscated: m_iHealth -> z_X8kLm9 (random garbage)\n"
              << "                      - Type-Swapped: m_iHealth -> m_iTeamNum (same type!)\n"
              << "                      - Mixed: randomly swap OR garbage (max confusion)\n"
              << "  --export-map <file> Export scramble mapping to JSON file\n"
              << "  --import-map <file> Import scramble mapping from JSON file\n"
              << "                      (Use same mapping on client.dll AND server.dll)\n"
              << "  --exclude <pattern> Exclude strings matching pattern from scrambling\n"
              << "  --exclude-file <f>  Load exclusions from file (one per line, # for comments)\n\n"
              << "Offset Shifting (breaks ALL external cheats using public offsets):\n"
              << "  --shift-offsets     Pad .data section to shift all global variable offsets\n"
              << "                      External cheats using hazedumper offsets get garbage\n"
              << "  --shift-size <hex>  Padding size in hex (default: random 0x1000-0x10000)\n"
              << "  --shift-section <s> Target section to pad (default: .data)\n"
              << "  --shift-dry-run     Analyze without modifying binary\n\n"
              << "Examples:\n"
              << "  " << program << " client.dll --netvars\n"
              << "  " << program << " client.dll --scramble-netvars -s 12345 --export-map mapping.json\n"
              << "  " << program << " server.dll --import-map mapping.json -o server_scrambled.dll\n"
              << "  " << program << " client.dll --shift-offsets -o client_protected.dll\n"
              << "  " << program << " client.dll --shift-offsets --shift-size 0x5000 -s 42 -o client_protected.dll\n"
              << "  " << program << " client.dll --shift-offsets --shift-dry-run\n";
}

int main(int argc, char* argv[]) {
    std::cout << "=== Command Strip Mutator ===\n" << std::endl;

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    // Parse arguments
    std::string input_path;
    std::string output_path;
    uint32_t seed = 0;
    bool has_seed = false;
    float probability = 1.0f;
    bool info_only = false;
    bool list_strings = false;
    bool list_netvars = false;

    // NetVar scrambling options
    bool scramble_netvars = false;
    bool scramble_dt_only = false;
    bool scramble_members_only = false;
    bool chaos_mode = false;
    std::string export_map_path;
    std::string import_map_path;
    std::vector<std::string> exclusions;

    // Instruction mutation options
    bool mutate_text = true;

    // Offset shifting options
    bool shift_offsets = false;
    bool shift_dry_run = false;
    size_t shift_size = 0;  // 0 = random
    std::string shift_section = ".data";

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];

        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "-o" && i + 1 < argc) {
            output_path = argv[++i];
        } else if (arg == "-s" && i + 1 < argc) {
            seed = static_cast<uint32_t>(std::stoul(argv[++i]));
            has_seed = true;
        } else if (arg == "-p" && i + 1 < argc) {
            probability = std::stof(argv[++i]);
        } else if (arg == "--info") {
            info_only = true;
        } else if (arg == "--strings") {
            list_strings = true;
        } else if (arg == "--netvars") {
            list_netvars = true;
        } else if (arg == "--scramble-netvars") {
            scramble_netvars = true;
        } else if (arg == "--scramble-dt") {
            scramble_dt_only = true;
            scramble_netvars = true;
        } else if (arg == "--scramble-members") {
            scramble_members_only = true;
            scramble_netvars = true;
        } else if (arg == "--chaos") {
            chaos_mode = true;
        } else if (arg == "--export-map" && i + 1 < argc) {
            export_map_path = argv[++i];
        } else if (arg == "--import-map" && i + 1 < argc) {
            import_map_path = argv[++i];
        } else if (arg == "--exclude" && i + 1 < argc) {
            exclusions.push_back(argv[++i]);
        } else if (arg == "--exclude-file" && i + 1 < argc) {
            // Load exclusions from file (one pattern per line)
            std::string excl_file = argv[++i];
            std::ifstream ef(excl_file);
            if (ef.is_open()) {
                std::string line;
                while (std::getline(ef, line)) {
                    // Trim whitespace
                    size_t start = line.find_first_not_of(" \t\r\n");
                    size_t end = line.find_last_not_of(" \t\r\n");
                    if (start != std::string::npos && end != std::string::npos) {
                        line = line.substr(start, end - start + 1);
                    }
                    // Skip empty lines and comments
                    if (!line.empty() && line[0] != '#') {
                        exclusions.push_back(line);
                    }
                }
                ef.close();
            } else {
                std::cerr << "Warning: Could not open exclusion file: " << excl_file << std::endl;
            }
        } else if (arg == "--mutate-text") {
            mutate_text = true;
        } else if (arg == "--no-mutate-text") {
            mutate_text = false;
        } else if (arg == "--shift-offsets") {
            shift_offsets = true;
        } else if (arg == "--shift-dry-run") {
            shift_offsets = true;
            shift_dry_run = true;
        } else if (arg == "--shift-size" && i + 1 < argc) {
            shift_size = std::stoull(argv[++i], nullptr, 16);
        } else if (arg == "--shift-section" && i + 1 < argc) {
            shift_section = argv[++i];
        } else if (arg[0] != '-') {
            if (input_path.empty()) {
                input_path = arg;
            }
        }
    }

    if (input_path.empty()) {
        std::cerr << "Error: No input file specified\n";
        print_usage(argv[0]);
        return 1;
    }

    // Determine if we need to write output
    bool needs_output = scramble_netvars || mutate_text ||
                        (shift_offsets && !shift_dry_run);

    // Generate default output path if not specified
    if (output_path.empty() && needs_output && !info_only && !list_strings && !list_netvars) {
        fs::path p(input_path);
        output_path = p.stem().string() + "_mutated" + p.extension().string();
    }

    // Load the binary
    Mutator::LiefWrapper pe;
    if (!pe.load(input_path)) {
        std::cerr << "Failed to load: " << input_path << std::endl;
        return 1;
    }

    // Print basic info
    std::cout << "\n=== Binary Info ===" << std::endl;
    std::cout << "Architecture: " << (pe.is_64bit() ? "x64" : "x86") << std::endl;
    std::cout << "Image Base: 0x" << std::hex << pe.image_base() << std::dec << std::endl;
    std::cout << "Entry Point: 0x" << std::hex << pe.entry_point() << std::dec << std::endl;

    std::cout << "\nSections:" << std::endl;
    for (const auto& name : pe.get_section_names()) {
        auto section = pe.get_section(name);
        std::cout << "  " << name
                  << " (VA: 0x" << std::hex << section.virtual_address
                  << ", Size: 0x" << section.raw_size << std::dec << ")" << std::endl;
    }

    // List strings mode
    if (list_strings) {
        std::cout << "\n=== Strings in .rdata ===" << std::endl;
        auto strings = pe.find_strings(6);  // Minimum 6 chars
        std::cout << "Total strings found: " << strings.size() << std::endl;
        for (const auto& [rva, str] : strings) {
            std::cout << "  0x" << std::hex << rva << std::dec << ": " << str << std::endl;
        }
        return 0;
    }

    // List NetVars mode
    if (list_netvars) {
        std::cout << "\n=== NetVar Strings ===" << std::endl;
        auto strings = pe.find_strings(3);

        Mutator::NetVarScrambler scanner;
        auto netvars = scanner.scan_netvars(strings);

        size_t dt_count = 0, member_count = 0, class_count = 0;
        for (const auto& entry : netvars) {
            std::string type = entry.is_datatable ? "[DT]" :
                              (entry.is_member ? "[m_]" : "[C_]");
            std::cout << "  " << type << " 0x" << std::hex << entry.rva << std::dec
                      << ": " << entry.original << std::endl;
            if (entry.is_datatable) dt_count++;
            if (entry.is_member) member_count++;
            if (entry.is_class) class_count++;
        }

        std::cout << "\nSummary:" << std::endl;
        std::cout << "  DataTables (DT_*): " << dt_count << std::endl;
        std::cout << "  Members (m_*):     " << member_count << std::endl;
        std::cout << "  Classes (C_*):     " << class_count << std::endl;
        std::cout << "  Total:             " << netvars.size() << std::endl;
        return 0;
    }

    // Info only mode
    if (info_only) {
        return 0;
    }

    // =========================================================================
    // NetVar Scrambling Pass
    // =========================================================================
    if (scramble_netvars) {
        std::cout << "\n=== NetVar Scrambling Pass ===" << std::endl;

        Mutator::NetVarScrambler scrambler;

        // Configure what to scramble
        if (scramble_dt_only) {
            scrambler.set_scramble_datatables(true);
            scrambler.set_scramble_members(false);
            scrambler.set_scramble_classes(false);
            std::cout << "Mode: DataTables (DT_*) only" << std::endl;
        } else if (scramble_members_only) {
            scrambler.set_scramble_datatables(false);
            scrambler.set_scramble_members(true);
            scrambler.set_scramble_classes(false);
            std::cout << "Mode: Members (m_*) only" << std::endl;
        } else {
            std::cout << "Mode: All NetVars (DT_*, m_*, C_*)" << std::endl;
        }

        // Add exclusions
        for (const auto& excl : exclusions) {
            scrambler.add_exclusion(excl);
            std::cout << "Excluding: " << excl << std::endl;
        }

        // Enable chaos mode if requested
        if (chaos_mode) {
            scrambler.set_chaos_mode(true);
        }

        // Import existing mapping or generate new one
        if (!import_map_path.empty()) {
            std::cout << "Importing mapping from: " << import_map_path << std::endl;
            if (!scrambler.import_mapping_json(import_map_path)) {
                std::cerr << "Failed to import mapping file" << std::endl;
                return 1;
            }
        } else {
            // Set seed for deterministic generation
            if (!has_seed) {
                // Generate random seed if not specified
                seed = static_cast<uint32_t>(std::random_device{}());
                std::cout << "Generated seed: " << seed << std::endl;
            } else {
                std::cout << "Using seed: " << seed << std::endl;
            }
            scrambler.set_seed(seed);
        }

        // Scan for NetVar strings
        auto all_strings = pe.find_strings(2);
        auto netvars = scrambler.scan_netvars(all_strings);

        if (netvars.empty()) {
            std::cout << "No NetVar strings found to scramble" << std::endl;
        } else {
            // Generate or apply scrambled names
            if (import_map_path.empty()) {
                scrambler.generate_scrambled_names(netvars);
            } else {
                // Apply imported mapping (with case-insensitive fallback)
                for (auto& entry : netvars) {
                    std::string scrambled = scrambler.find_mapping_ignore_case(entry.original);
                    if (!scrambled.empty()) {
                        entry.scrambled = scrambled;
                    } else {
                        std::cerr << "Warning: No mapping for '" << entry.original
                                  << "' - skipping" << std::endl;
                        entry.scrambled = entry.original;
                    }
                }
            }

            // Apply the scrambling to the binary
            std::cout << "\nApplying scramble to " << netvars.size() << " strings..." << std::endl;
            size_t success = 0, failed = 0;
            for (const auto& entry : netvars) {
                if (entry.original == entry.scrambled) continue;

                // Patch the string in .rdata
                if (pe.patch_string(entry.rva, entry.scrambled)) {
                    success++;
                    // Show first few examples
                    if (success <= 5) {
                        std::cout << "  " << entry.original << " -> " << entry.scrambled << std::endl;
                    } else if (success == 6) {
                        std::cout << "  ... (showing first 5)" << std::endl;
                    }
                } else {
                    std::cerr << "  Failed: " << entry.original << " at 0x"
                              << std::hex << entry.rva << std::dec << std::endl;
                    failed++;
                }
            }

            std::cout << "\nScramble Results:" << std::endl;
            std::cout << "  Successful: " << success << std::endl;
            std::cout << "  Failed:     " << failed << std::endl;

            // Export mapping if requested
            if (!export_map_path.empty()) {
                if (scrambler.export_mapping_json(export_map_path)) {
                    std::cout << "\nMapping exported to: " << export_map_path << std::endl;
                    std::cout << "IMPORTANT: Use this same mapping file with --import-map\n"
                              << "           when processing server.dll to keep them synchronized!" << std::endl;
                } else {
                    std::cerr << "Failed to export mapping" << std::endl;
                }
            }
        }
    }

    // =========================================================================
    // Offset Shifting Pass (MUST be before instruction mutation!)
    // =========================================================================
    if (shift_offsets) {
        std::cout << "\n=== Offset Shifting Pass ===" << std::endl;

        Mutator::OffsetShifter shifter;
        shifter.set_verbose(true);
        shifter.set_dry_run(shift_dry_run);

        if (shift_size > 0) {
            shifter.set_padding_size(shift_size);
        }

        if (has_seed) {
            shifter.set_seed(seed);
        }

        if (!pe.has_section(shift_section)) {
            std::cerr << "Target section not found: " << shift_section << std::endl;
            return 1;
        }

        if (!shifter.shift_section(pe, shift_section)) {
            std::cerr << "Offset shifting failed" << std::endl;
            if (!shift_dry_run) {
                return 1;
            }
        }

        auto stats = shifter.get_stats();
        std::cout << "\nOffset Shifting Results:" << std::endl;
        std::cout << "  Padding size:         0x" << std::hex << stats.padding_size << std::dec << std::endl;
        std::cout << "  Relocations scanned:  " << stats.total_relocations_scanned << std::endl;
        std::cout << "  Code->data refs:      " << stats.references_in_data << std::endl;
        std::cout << "  Data->data refs:      " << stats.self_references << std::endl;
        std::cout << "  Subsequent sect refs: " << stats.refs_to_subsequent << std::endl;
        std::cout << "  Refs skipped:         " << stats.references_skipped << std::endl;
    }

    // =========================================================================
    // Instruction Mutation Pass
    // =========================================================================
    if (mutate_text) {
        // Initialize mutator
        Mutator::ZydisMutator mutator;
        if (!mutator.init(pe.is_64bit())) {
            std::cerr << "Failed to initialize Zydis mutator" << std::endl;
            return 1;
        }

        if (has_seed) {
            std::cout << "\nUsing seed: " << seed << std::endl;
            mutator.set_seed(seed);
        }

        mutator.set_mutation_probability(probability);
        std::cout << "Mutation probability: " << (probability * 100) << "%" << std::endl;

        // Get .text section
        if (!pe.has_section(".text")) {
            std::cerr << "No .text section found" << std::endl;
            return 1;
        }

        auto text_bytes = pe.get_section_bytes(".text");
        std::cout << "\n=== Mutating .text section ===" << std::endl;
        std::cout << "Original size: " << text_bytes.size() << " bytes" << std::endl;

        // Mutate the section
        Mutator::MutationStats stats;
        auto mutated_bytes = mutator.mutate_section(text_bytes, stats);

        std::cout << "\nMutation Statistics:" << std::endl;
        std::cout << "  Total instructions: " << stats.total_instructions << std::endl;
        std::cout << "  Mutated: " << stats.mutated_instructions << std::endl;
        std::cout << "  NOPs inserted: " << stats.nops_inserted << std::endl;
        std::cout << "  Failed mutations: " << stats.failed_mutations << std::endl;

        if (mutated_bytes.size() != text_bytes.size()) {
            std::cerr << "Warning: Section size changed (" << text_bytes.size()
                      << " -> " << mutated_bytes.size() << ")" << std::endl;
        }

        // Write back the mutated section
        if (!pe.set_section_bytes(".text", mutated_bytes)) {
            std::cerr << "Failed to update .text section" << std::endl;
            return 1;
        }
    }

    // =========================================================================
    // Save the modified binary
    // =========================================================================
    if (needs_output && !output_path.empty()) {
        std::cout << "\n=== Saving ===" << std::endl;
        if (!pe.save(output_path)) {
            std::cerr << "Failed to save: " << output_path << std::endl;
            return 1;
        }

        std::cout << "\nSuccess! Output: " << output_path << std::endl;
    } else {
        std::cout << "\nNo output written (analysis mode)" << std::endl;
    }

    return 0;
}
