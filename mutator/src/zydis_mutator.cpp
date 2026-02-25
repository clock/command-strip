#include "zydis_mutator.hpp"
#include <iostream>
#include <cstring>

namespace Mutator {

ZydisMutator::ZydisMutator() : rng_(std::random_device{}()) {}
ZydisMutator::~ZydisMutator() = default;

bool ZydisMutator::init(bool is_64bit) {
    is_64bit_ = is_64bit;

    ZyanStatus status;
    if (is_64bit) {
        status = ZydisDecoderInit(&decoder_, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        status = ZydisDecoderInit(&decoder_, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    }

    if (!ZYAN_SUCCESS(status)) {
        std::cerr << "[ZydisMutator] Failed to initialize decoder" << std::endl;
        return false;
    }

    status = ZydisFormatterInit(&formatter_, ZYDIS_FORMATTER_STYLE_INTEL);
    if (!ZYAN_SUCCESS(status)) {
        std::cerr << "[ZydisMutator] Failed to initialize formatter" << std::endl;
        return false;
    }

    initialized_ = true;
    std::cout << "[ZydisMutator] Initialized for " << (is_64bit ? "x64" : "x86") << std::endl;
    return true;
}

bool ZydisMutator::decode_instruction(const uint8_t* data, size_t size, size_t offset, DecodedInstr& out) {
    if (!initialized_) return false;

    ZyanStatus status = ZydisDecoderDecodeFull(&decoder_, data, size, &out.instr, out.operands);
    if (!ZYAN_SUCCESS(status)) {
        return false;
    }

    out.offset = offset;
    out.length = out.instr.length;
    out.mutated = false;
    return true;
}

std::vector<DecodedInstr> ZydisMutator::decode_all(const uint8_t* data, size_t size) {
    std::vector<DecodedInstr> result;
    size_t offset = 0;

    while (offset < size) {
        DecodedInstr instr;
        if (decode_instruction(data + offset, size - offset, offset, instr)) {
            result.push_back(instr);
            offset += instr.length;
        } else {
            // Skip byte if decode fails
            offset++;
        }
    }

    return result;
}

std::vector<uint8_t> ZydisMutator::encode_instruction(const DecodedInstr& instr) {
    ZydisEncoderRequest request;
    ZyanStatus status = ZydisEncoderDecodedInstructionToEncoderRequest(
        &instr.instr, instr.operands, instr.instr.operand_count_visible, &request);

    if (!ZYAN_SUCCESS(status)) {
        return {};
    }

    return encode_request(request);
}

std::vector<uint8_t> ZydisMutator::encode_request(const ZydisEncoderRequest& request) {
    uint8_t buffer[ZYDIS_MAX_INSTRUCTION_LENGTH];
    ZyanUSize length = sizeof(buffer);

    ZyanStatus status = ZydisEncoderEncodeInstruction(&request, buffer, &length);
    if (!ZYAN_SUCCESS(status)) {
        return {};
    }

    return std::vector<uint8_t>(buffer, buffer + length);
}

std::vector<uint8_t> ZydisMutator::make_nops(size_t count) {
    std::vector<uint8_t> nops(count);
    ZydisEncoderNopFill(nops.data(), count);
    return nops;
}

void ZydisMutator::set_seed(uint32_t seed) {
    rng_.seed(seed);
}

void ZydisMutator::set_mutation_probability(float prob) {
    mutation_probability_ = std::max(0.0f, std::min(1.0f, prob));
}

bool ZydisMutator::should_mutate() {
    if (mutation_probability_ >= 1.0f) return true;
    if (mutation_probability_ <= 0.0f) return false;
    std::uniform_real_distribution<float> dist(0.0f, 1.0f);
    return dist(rng_) < mutation_probability_;
}

bool ZydisMutator::is_gpr(ZydisRegister reg) const {
    return (reg >= ZYDIS_REGISTER_AL && reg <= ZYDIS_REGISTER_R15);
}

int ZydisMutator::get_register_size(ZydisRegister reg) const {
    return ZydisRegisterGetWidth(is_64bit_ ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32, reg);
}

bool ZydisMutator::has_memory_operand(const DecodedInstr& instr) const {
    for (int i = 0; i < instr.instr.operand_count_visible; ++i) {
        if (instr.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            return true;
        }
    }
    return false;
}

std::string ZydisMutator::get_mnemonic(const DecodedInstr& instr) const {
    return ZydisMnemonicGetString(instr.instr.mnemonic);
}

std::string ZydisMutator::format_instruction(const DecodedInstr& instr, uint64_t runtime_addr) const {
    char buffer[256];
    ZydisFormatterFormatInstruction(&formatter_, &instr.instr, instr.operands,
        instr.instr.operand_count_visible, buffer, sizeof(buffer), runtime_addr, nullptr);
    return std::string(buffer);
}

// ============================================================================
// Substitution patterns
// ============================================================================

// mov reg, imm -> push imm; pop reg (only for 32/64-bit registers, changes stack)
// This is not always safe, so we use a simpler approach:
// mov reg, imm -> xor reg, reg; add reg, imm (if imm is small) or lea reg, [imm]
bool ZydisMutator::try_substitute_mov_imm(DecodedInstr& instr, ZydisEncoderRequest& out) {
    if (instr.instr.mnemonic != ZYDIS_MNEMONIC_MOV) return false;
    if (instr.instr.operand_count_visible != 2) return false;

    // Check: mov reg, imm
    if (instr.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    if (instr.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;

    ZydisRegister reg = instr.operands[0].reg.value;
    if (!is_gpr(reg)) return false;

    // For now, we just re-encode the same instruction
    // A more advanced mutation would split this into multiple instructions
    // which requires handling instruction length changes

    return false; // Not implemented yet - needs multi-instruction support
}

// xor reg, reg -> sub reg, reg (both zero the register)
bool ZydisMutator::try_substitute_xor_self(DecodedInstr& instr, ZydisEncoderRequest& out) {
    if (instr.instr.mnemonic != ZYDIS_MNEMONIC_XOR) return false;
    if (instr.instr.operand_count_visible != 2) return false;

    // Check: xor reg, reg (same register)
    if (instr.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    if (instr.operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    if (instr.operands[0].reg.value != instr.operands[1].reg.value) return false;

    ZydisRegister reg = instr.operands[0].reg.value;

    // Build: sub reg, reg
    memset(&out, 0, sizeof(out));
    out.mnemonic = ZYDIS_MNEMONIC_SUB;
    out.machine_mode = is_64bit_ ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
    out.operand_count = 2;
    out.operands[0].type = ZYDIS_OPERAND_TYPE_REGISTER;
    out.operands[0].reg.value = reg;
    out.operands[1].type = ZYDIS_OPERAND_TYPE_REGISTER;
    out.operands[1].reg.value = reg;

    return true;
}

// add reg, imm -> sub reg, -imm (when imm fits in signed range)
bool ZydisMutator::try_substitute_add(DecodedInstr& instr, ZydisEncoderRequest& out) {
    if (instr.instr.mnemonic != ZYDIS_MNEMONIC_ADD) return false;
    if (instr.instr.operand_count_visible != 2) return false;

    // Check: add reg, imm
    if (instr.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    if (instr.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;

    ZydisRegister reg = instr.operands[0].reg.value;
    int64_t imm = instr.operands[1].imm.value.s;

    // Build: sub reg, -imm
    memset(&out, 0, sizeof(out));
    out.mnemonic = ZYDIS_MNEMONIC_SUB;
    out.machine_mode = is_64bit_ ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
    out.operand_count = 2;
    out.operands[0].type = ZYDIS_OPERAND_TYPE_REGISTER;
    out.operands[0].reg.value = reg;
    out.operands[1].type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
    out.operands[1].imm.s = -imm;

    return true;
}

// sub reg, imm -> add reg, -imm
bool ZydisMutator::try_substitute_sub(DecodedInstr& instr, ZydisEncoderRequest& out) {
    if (instr.instr.mnemonic != ZYDIS_MNEMONIC_SUB) return false;
    if (instr.instr.operand_count_visible != 2) return false;

    // Check: sub reg, imm
    if (instr.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    if (instr.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;

    ZydisRegister reg = instr.operands[0].reg.value;
    int64_t imm = instr.operands[1].imm.value.s;

    // Build: add reg, -imm
    memset(&out, 0, sizeof(out));
    out.mnemonic = ZYDIS_MNEMONIC_ADD;
    out.machine_mode = is_64bit_ ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
    out.operand_count = 2;
    out.operands[0].type = ZYDIS_OPERAND_TYPE_REGISTER;
    out.operands[0].reg.value = reg;
    out.operands[1].type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
    out.operands[1].imm.s = -imm;

    return true;
}

// test reg, reg -> or reg, reg (both set flags based on reg value)
bool ZydisMutator::try_substitute_test_self(DecodedInstr& instr, ZydisEncoderRequest& out) {
    if (instr.instr.mnemonic != ZYDIS_MNEMONIC_TEST) return false;
    if (instr.instr.operand_count_visible != 2) return false;

    // Check: test reg, reg (same register)
    if (instr.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    if (instr.operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    if (instr.operands[0].reg.value != instr.operands[1].reg.value) return false;

    ZydisRegister reg = instr.operands[0].reg.value;

    // Build: or reg, reg
    memset(&out, 0, sizeof(out));
    out.mnemonic = ZYDIS_MNEMONIC_OR;
    out.machine_mode = is_64bit_ ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
    out.operand_count = 2;
    out.operands[0].type = ZYDIS_OPERAND_TYPE_REGISTER;
    out.operands[0].reg.value = reg;
    out.operands[1].type = ZYDIS_OPERAND_TYPE_REGISTER;
    out.operands[1].reg.value = reg;

    return true;
}

// cmp reg, 0 -> test reg, reg (both set ZF if reg is zero)
bool ZydisMutator::try_substitute_cmp_zero(DecodedInstr& instr, ZydisEncoderRequest& out) {
    if (instr.instr.mnemonic != ZYDIS_MNEMONIC_CMP) return false;
    if (instr.instr.operand_count_visible != 2) return false;

    // Check: cmp reg, 0
    if (instr.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    if (instr.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
    if (instr.operands[1].imm.value.u != 0) return false;

    ZydisRegister reg = instr.operands[0].reg.value;

    // Build: test reg, reg
    memset(&out, 0, sizeof(out));
    out.mnemonic = ZYDIS_MNEMONIC_TEST;
    out.machine_mode = is_64bit_ ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
    out.operand_count = 2;
    out.operands[0].type = ZYDIS_OPERAND_TYPE_REGISTER;
    out.operands[0].reg.value = reg;
    out.operands[1].type = ZYDIS_OPERAND_TYPE_REGISTER;
    out.operands[1].reg.value = reg;

    return true;
}

// inc reg -> add reg, 1
bool ZydisMutator::try_substitute_inc(DecodedInstr& instr, ZydisEncoderRequest& out) {
    if (instr.instr.mnemonic != ZYDIS_MNEMONIC_INC) return false;
    if (instr.instr.operand_count_visible != 1) return false;

    if (instr.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;

    ZydisRegister reg = instr.operands[0].reg.value;

    // Build: add reg, 1
    memset(&out, 0, sizeof(out));
    out.mnemonic = ZYDIS_MNEMONIC_ADD;
    out.machine_mode = is_64bit_ ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
    out.operand_count = 2;
    out.operands[0].type = ZYDIS_OPERAND_TYPE_REGISTER;
    out.operands[0].reg.value = reg;
    out.operands[1].type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
    out.operands[1].imm.s = 1;

    return true;
}

// dec reg -> sub reg, 1
bool ZydisMutator::try_substitute_dec(DecodedInstr& instr, ZydisEncoderRequest& out) {
    if (instr.instr.mnemonic != ZYDIS_MNEMONIC_DEC) return false;
    if (instr.instr.operand_count_visible != 1) return false;

    if (instr.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;

    ZydisRegister reg = instr.operands[0].reg.value;

    // Build: sub reg, 1
    memset(&out, 0, sizeof(out));
    out.mnemonic = ZYDIS_MNEMONIC_SUB;
    out.machine_mode = is_64bit_ ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
    out.operand_count = 2;
    out.operands[0].type = ZYDIS_OPERAND_TYPE_REGISTER;
    out.operands[0].reg.value = reg;
    out.operands[1].type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
    out.operands[1].imm.s = 1;

    return true;
}

std::vector<uint8_t> ZydisMutator::mutate_instruction(DecodedInstr& instr, bool& mutated) {
    mutated = false;

    if (!should_mutate()) {
        // Return original bytes
        return encode_instruction(instr);
    }

    ZydisEncoderRequest request;

    // Try each substitution pattern
    if (try_substitute_xor_self(instr, request) ||
        try_substitute_test_self(instr, request) ||
        try_substitute_cmp_zero(instr, request) ||
        try_substitute_add(instr, request) ||
        try_substitute_sub(instr, request) ||
        try_substitute_inc(instr, request) ||
        try_substitute_dec(instr, request)) {

        auto encoded = encode_request(request);
        if (!encoded.empty()) {
            mutated = true;
            instr.mutated = true;
            return encoded;
        }
    }

    // No substitution applied, return original
    return encode_instruction(instr);
}

std::vector<uint8_t> ZydisMutator::mutate_section(const std::vector<uint8_t>& code, MutationStats& stats) {
    stats = MutationStats{};

    if (code.empty()) return code;

    // Decode all instructions
    auto instructions = decode_all(code.data(), code.size());
    stats.total_instructions = instructions.size();

    // Process each instruction
    std::vector<uint8_t> result;
    result.reserve(code.size());

    size_t prev_end = 0;

    for (auto& instr : instructions) {
        // Copy any bytes between previous instruction and this one (unlikely but possible)
        if (instr.offset > prev_end) {
            result.insert(result.end(), code.begin() + prev_end, code.begin() + instr.offset);
        }

        bool mutated = false;
        auto new_bytes = mutate_instruction(instr, mutated);

        if (new_bytes.empty()) {
            // Encoding failed, keep original
            result.insert(result.end(), code.begin() + instr.offset,
                         code.begin() + instr.offset + instr.length);
            stats.failed_mutations++;
        } else {
            // Handle size difference
            if (new_bytes.size() < instr.length) {
                // New instruction is smaller, pad with NOPs
                auto nops = make_nops(instr.length - new_bytes.size());
                result.insert(result.end(), new_bytes.begin(), new_bytes.end());
                result.insert(result.end(), nops.begin(), nops.end());
                stats.nops_inserted += nops.size();
            } else if (new_bytes.size() > instr.length) {
                // New instruction is larger - this is problematic
                // For now, skip mutation and keep original
                result.insert(result.end(), code.begin() + instr.offset,
                             code.begin() + instr.offset + instr.length);
                stats.failed_mutations++;
            } else {
                // Same size, just replace
                result.insert(result.end(), new_bytes.begin(), new_bytes.end());
            }

            if (mutated) {
                stats.mutated_instructions++;
            }
        }

        prev_end = instr.offset + instr.length;
    }

    // Copy any remaining bytes after last instruction
    if (prev_end < code.size()) {
        result.insert(result.end(), code.begin() + prev_end, code.end());
    }

    return result;
}

} // namespace Mutator
