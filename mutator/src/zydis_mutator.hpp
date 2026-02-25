#pragma once

#include <Zydis/Zydis.h>
#include <vector>
#include <cstdint>
#include <functional>
#include <random>
#include <string>

namespace Mutator {

// Represents a decoded instruction with metadata
struct DecodedInstr {
    ZydisDecodedInstruction instr;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    size_t offset;      // Offset in the original buffer
    size_t length;      // Original instruction length
    bool mutated;       // Whether this instruction was mutated
};

// Statistics for mutation pass
struct MutationStats {
    size_t total_instructions = 0;
    size_t mutated_instructions = 0;
    size_t nops_inserted = 0;
    size_t failed_mutations = 0;
};

class ZydisMutator {
public:
    ZydisMutator();
    ~ZydisMutator();

    // Initialize for 32-bit or 64-bit code
    bool init(bool is_64bit);

    // Decode a single instruction
    bool decode_instruction(const uint8_t* data, size_t size, size_t offset, DecodedInstr& out);

    // Decode all instructions in a buffer
    std::vector<DecodedInstr> decode_all(const uint8_t* data, size_t size);

    // Encode an instruction back to bytes
    std::vector<uint8_t> encode_instruction(const DecodedInstr& instr);

    // Re-encode from ZydisEncoderRequest
    std::vector<uint8_t> encode_request(const ZydisEncoderRequest& request);

    // Fill with NOPs
    static std::vector<uint8_t> make_nops(size_t count);

    // Instruction substitution patterns
    // Returns true if substitution was applied, false if not applicable
    bool try_substitute_mov_imm(DecodedInstr& instr, ZydisEncoderRequest& out);
    bool try_substitute_xor_self(DecodedInstr& instr, ZydisEncoderRequest& out);
    bool try_substitute_add(DecodedInstr& instr, ZydisEncoderRequest& out);
    bool try_substitute_sub(DecodedInstr& instr, ZydisEncoderRequest& out);
    bool try_substitute_test_self(DecodedInstr& instr, ZydisEncoderRequest& out);
    bool try_substitute_cmp_zero(DecodedInstr& instr, ZydisEncoderRequest& out);
    bool try_substitute_inc(DecodedInstr& instr, ZydisEncoderRequest& out);
    bool try_substitute_dec(DecodedInstr& instr, ZydisEncoderRequest& out);

    // Apply all possible substitutions to a single instruction
    // Returns mutated bytes (may be different size than original)
    std::vector<uint8_t> mutate_instruction(DecodedInstr& instr, bool& mutated);

    // Mutate an entire code section
    // Handles size changes by inserting/removing NOPs
    std::vector<uint8_t> mutate_section(const std::vector<uint8_t>& code, MutationStats& stats);

    // Get instruction mnemonic as string (for debugging)
    std::string get_mnemonic(const DecodedInstr& instr) const;

    // Get formatted instruction string (for debugging)
    std::string format_instruction(const DecodedInstr& instr, uint64_t runtime_addr = 0) const;

    // Set random seed for deterministic mutation
    void set_seed(uint32_t seed);

    // Set mutation probability (0.0 - 1.0)
    void set_mutation_probability(float prob);

private:
    ZydisDecoder decoder_;
    ZydisFormatter formatter_;
    bool initialized_ = false;
    bool is_64bit_ = true;
    std::mt19937 rng_;
    float mutation_probability_ = 1.0f;

    // Helper to check if register is a general-purpose register
    bool is_gpr(ZydisRegister reg) const;

    // Get register size in bits
    int get_register_size(ZydisRegister reg) const;

    // Check if instruction has memory operand
    bool has_memory_operand(const DecodedInstr& instr) const;

    // Should we mutate this instruction? (Based on probability)
    bool should_mutate();
};

} // namespace Mutator
