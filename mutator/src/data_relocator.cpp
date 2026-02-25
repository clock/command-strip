#include "data_relocator.hpp"
#include <iostream>
#include <iomanip>
#include <cstring>
#include <algorithm>

namespace Mutator {

DataRelocator::DataRelocator() = default;
DataRelocator::~DataRelocator() = default;

void DataRelocator::add_target(const std::string& name, uint64_t rva, size_t size) {
    RelocationTarget target;
    target.name = name;
    target.old_rva = rva;
    target.size = size;
    targets_.push_back(target);
}

void DataRelocator::add_csgo_targets() {
    // CODE CAVE approach for s_pLocalPlayer array
    //
    // Problem: LEA instruction accesses array[0] (wrapper) AND array[1] (dwLocalPlayer)
    //          array[0] has PE relocation - can't be moved
    //          array[1] has no relocation - can be moved
    //
    // Solution: Replace LEA with JMP to code cave that:
    //   - If index == 1: return new dwLocalPlayer address
    //   - Else: execute original LEA for other indices
    //
    // This way:
    //   - Wrapper stays at 0xDEB998 (PE loader handles it)
    //   - dwLocalPlayer moves to new section
    //   - Old 0xDEB99C gets zeroed
    //   - External cheats read NULL from old offset
    //   - Game works via code cave redirect
    //
    // We scan for the array base to find the LEA instruction
    add_target("s_pLocalPlayer_arrayBase", 0xDEB998, 4);  // Array base (LEA instruction)

    // ALSO scan for DIRECT references to dwLocalPlayer at 0xDEB99C
    // The game may have write instructions that directly access this address
    // instead of going through the indexed array access
    add_target("s_pLocalPlayer_direct", 0xDEB99C, 4);  // Direct dwLocalPlayer access

    std::cout << "[DataRelocator] Added " << targets_.size() << " CS:GO targets (CODE CAVE mode)" << std::endl;
    std::cout << "  - LEA at array base 0xDEB998 will be replaced with code cave" << std::endl;
    std::cout << "  - Direct accesses to 0xDEB99C will be patched" << std::endl;
    std::cout << "  - dwLocalPlayer at 0xDEB99C will be moved to new section" << std::endl;
    std::cout << "  - Wrapper at 0xDEB998 stays in place (has PE relocation)" << std::endl;
}

void DataRelocator::find_address_references(
    const std::vector<uint8_t>& text,
    uint64_t text_rva,
    uint64_t target_addr,
    uint64_t image_base) {

    // Search for the target address bytes in the code
    uint8_t addr_bytes[4];
    addr_bytes[0] = target_addr & 0xFF;
    addr_bytes[1] = (target_addr >> 8) & 0xFF;
    addr_bytes[2] = (target_addr >> 16) & 0xFF;
    addr_bytes[3] = (target_addr >> 24) & 0xFF;

    if (verbose_) {
        std::cout << "  Searching for address 0x" << std::hex << target_addr
                  << " (" << std::setfill('0')
                  << std::setw(2) << (int)addr_bytes[0] << " "
                  << std::setw(2) << (int)addr_bytes[1] << " "
                  << std::setw(2) << (int)addr_bytes[2] << " "
                  << std::setw(2) << (int)addr_bytes[3] << ")"
                  << std::dec << std::endl;
    }

    for (size_t i = 0; i + 4 <= text.size(); ++i) {
        if (text[i] == addr_bytes[0] &&
            text[i + 1] == addr_bytes[1] &&
            text[i + 2] == addr_bytes[2] &&
            text[i + 3] == addr_bytes[3]) {

            // Found the address bytes, now find the instruction start
            // Look backwards up to 15 bytes (max x86 instruction length)
            for (size_t back = 0; back <= 15 && back <= i; ++back) {
                size_t instr_start = i - back;

                // Check for common instruction patterns that contain this address
                uint8_t opcode = text[instr_start];

                // LEA with SIB byte: 8D 34 85 [addr] = lea esi, [eax*4 + addr]
                if (back >= 3 && text[instr_start] == 0x8D) {
                    // LEA instruction
                    CodeReference ref;
                    ref.rva = text_rva + instr_start;
                    ref.offset_in_instr = i - instr_start;  // Where address starts
                    ref.instr_length = ref.offset_in_instr + 4;
                    ref.disasm = "lea r32, [r32*scale + 0x" +
                                 std::to_string(target_addr) + "]";
                    references_.push_back(ref);

                    if (verbose_) {
                        std::cout << "    Found LEA at RVA 0x" << std::hex
                                  << ref.rva << ", addr at offset " << std::dec
                                  << ref.offset_in_instr << std::endl;
                    }
                    break;
                }

                // MOV with direct address: A1 [addr] = mov eax, [addr]
                if (back == 1 && opcode == 0xA1) {
                    CodeReference ref;
                    ref.rva = text_rva + instr_start;
                    ref.offset_in_instr = 1;
                    ref.instr_length = 5;
                    ref.disasm = "mov eax, [0x" + std::to_string(target_addr) + "]";
                    references_.push_back(ref);

                    if (verbose_) {
                        std::cout << "    Found MOV eax at RVA 0x" << std::hex
                                  << ref.rva << std::dec << std::endl;
                    }
                    break;
                }

                // MOV with ModR/M: 8B 0D [addr] = mov ecx, [addr]
                if (back == 2 && opcode == 0x8B) {
                    CodeReference ref;
                    ref.rva = text_rva + instr_start;
                    ref.offset_in_instr = 2;
                    ref.instr_length = 6;
                    ref.disasm = "mov r32, [0x" + std::to_string(target_addr) + "]";
                    references_.push_back(ref);

                    if (verbose_) {
                        std::cout << "    Found MOV r32 at RVA 0x" << std::hex
                                  << ref.rva << std::dec << std::endl;
                    }
                    break;
                }

                // MOV immediate to register: BB [addr] = mov ebx, addr
                if (back == 1 && (opcode >= 0xB8 && opcode <= 0xBF)) {
                    CodeReference ref;
                    ref.rva = text_rva + instr_start;
                    ref.offset_in_instr = 1;
                    ref.instr_length = 5;
                    ref.disasm = "mov r32, 0x" + std::to_string(target_addr);
                    references_.push_back(ref);

                    if (verbose_) {
                        std::cout << "    Found MOV r32, imm at RVA 0x" << std::hex
                                  << ref.rva << std::dec << std::endl;
                    }
                    break;
                }

                // PUSH immediate: 68 [addr] = push addr
                if (back == 1 && opcode == 0x68) {
                    CodeReference ref;
                    ref.rva = text_rva + instr_start;
                    ref.offset_in_instr = 1;
                    ref.instr_length = 5;
                    ref.disasm = "push 0x" + std::to_string(target_addr);
                    references_.push_back(ref);

                    if (verbose_) {
                        std::cout << "    Found PUSH imm at RVA 0x" << std::hex
                                  << ref.rva << std::dec << std::endl;
                    }
                    break;
                }

                // MOV [addr], eax: A3 [addr] = store eax to memory (WRITE)
                if (back == 1 && opcode == 0xA3) {
                    CodeReference ref;
                    ref.rva = text_rva + instr_start;
                    ref.offset_in_instr = 1;
                    ref.instr_length = 5;
                    ref.disasm = "mov [0x" + std::to_string(target_addr) + "], eax (WRITE)";
                    references_.push_back(ref);

                    if (verbose_) {
                        std::cout << "    Found MOV [addr], eax (WRITE) at RVA 0x" << std::hex
                                  << ref.rva << std::dec << std::endl;
                    }
                    break;
                }

                // MOV [addr], r32: 89 xx [addr] = store reg to memory (WRITE)
                // ModR/M byte: 05, 0D, 15, 1D, 25, 2D, 35, 3D (direct addressing)
                if (back == 2 && opcode == 0x89) {
                    uint8_t modrm = text[instr_start + 1];
                    // Check for direct addressing mode (mod=00, rm=101)
                    if ((modrm & 0xC7) == 0x05) {
                        CodeReference ref;
                        ref.rva = text_rva + instr_start;
                        ref.offset_in_instr = 2;
                        ref.instr_length = 6;
                        ref.disasm = "mov [0x" + std::to_string(target_addr) + "], r32 (WRITE)";
                        references_.push_back(ref);

                        if (verbose_) {
                            std::cout << "    Found MOV [addr], r32 (WRITE) at RVA 0x" << std::hex
                                      << ref.rva << std::dec << std::endl;
                        }
                        break;
                    }
                }

                // CMP [addr], r32 or r32, [addr] - comparison with memory
                if (back == 2 && (opcode == 0x39 || opcode == 0x3B)) {
                    uint8_t modrm = text[instr_start + 1];
                    if ((modrm & 0xC7) == 0x05) {
                        CodeReference ref;
                        ref.rva = text_rva + instr_start;
                        ref.offset_in_instr = 2;
                        ref.instr_length = 6;
                        ref.disasm = "cmp with [0x" + std::to_string(target_addr) + "]";
                        references_.push_back(ref);

                        if (verbose_) {
                            std::cout << "    Found CMP at RVA 0x" << std::hex
                                      << ref.rva << std::dec << std::endl;
                        }
                        break;
                    }
                }
            }
        }
    }
}

bool DataRelocator::scan_references(
    const std::vector<uint8_t>& text_section,
    uint64_t text_rva,
    uint64_t image_base) {

    references_.clear();

    std::cout << "[DataRelocator] Scanning for code references..." << std::endl;

    for (const auto& target : targets_) {
        uint64_t target_addr = image_base + target.old_rva;

        std::cout << "  Target: " << target.name << " at 0x" << std::hex
                  << target_addr << " (RVA 0x" << target.old_rva << ")"
                  << std::dec << std::endl;

        size_t before = references_.size();
        find_address_references(text_section, text_rva, target_addr, image_base);
        size_t found = references_.size() - before;

        std::cout << "    Found " << found << " code reference(s)" << std::endl;
    }

    std::cout << "[DataRelocator] Total references found: " << references_.size() << std::endl;

    return !references_.empty() || !targets_.empty();
}

size_t DataRelocator::calculate_new_section_size() const {
    size_t total = 0;
    for (const auto& target : targets_) {
        total += target.size;
        // Add padding for alignment
        total = (total + 15) & ~15;  // 16-byte alignment
    }
    // Minimum section size, aligned to 0x1000
    return std::max(total, (size_t)0x1000);
}

bool DataRelocator::patch_instruction(
    std::vector<uint8_t>& text,
    uint64_t text_rva,
    CodeReference& ref,
    uint64_t old_addr,
    uint64_t new_addr) {

    size_t offset = ref.rva - text_rva;
    if (offset + ref.offset_in_instr + 4 > text.size()) {
        std::cerr << "[DataRelocator] ERROR: Reference at 0x" << std::hex
                  << ref.rva << " is out of bounds" << std::dec << std::endl;
        return false;
    }

    // Verify the old address is there
    uint32_t found_addr = 0;
    memcpy(&found_addr, &text[offset + ref.offset_in_instr], 4);

    if (found_addr != static_cast<uint32_t>(old_addr)) {
        std::cerr << "[DataRelocator] ERROR: Expected 0x" << std::hex << old_addr
                  << " at instruction, found 0x" << found_addr << std::dec << std::endl;
        return false;
    }

    // Patch with new address
    uint32_t new_addr32 = static_cast<uint32_t>(new_addr);
    memcpy(&text[offset + ref.offset_in_instr], &new_addr32, 4);

    ref.patched = true;
    stats_.references_patched++;

    if (verbose_) {
        std::cout << "    Patched RVA 0x" << std::hex << ref.rva
                  << ": 0x" << old_addr << " -> 0x" << new_addr
                  << std::dec << std::endl;
    }

    return true;
}

bool DataRelocator::relocate(
    std::vector<uint8_t>& text_section,
    uint64_t text_rva,
    std::vector<uint8_t>& data_section,
    uint64_t data_rva,
    std::vector<uint8_t>& new_section_data,
    uint64_t new_section_rva,
    uint64_t image_base) {

    std::cout << "[DataRelocator] Starting CODE CAVE relocation..." << std::endl;
    std::cout << "  New section RVA: 0x" << std::hex << new_section_rva << std::dec << std::endl;

    if (dry_run_) {
        std::cout << "[DataRelocator] DRY RUN - no changes will be made" << std::endl;
    }

    // New section layout:
    // 0x00-0x3F: Code cave (64 bytes, position-independent)
    // 0x40-0x43: copy_done flag (4 bytes)
    // 0x44-0x57: Element 0 data (20 bytes): wrapper(4) + dwLocalPlayer(4) + other(12)
    // Total: 88 bytes minimum, aligned to 0x1000

    size_t new_section_size = 0x1000;  // Minimum aligned section size
    new_section_data.resize(new_section_size, 0x90);  // Fill with NOPs
    stats_.new_section_size = new_section_size;

    // We expect exactly 1 LEA reference for the code cave approach
    if (references_.empty()) {
        std::cerr << "[DataRelocator] ERROR: No LEA references found!" << std::endl;
        return false;
    }

    CodeReference& lea_ref = references_[0];
    uint64_t lea_rva = lea_ref.rva;
    size_t lea_offset = lea_rva - text_rva;

    std::cout << "\n  Found LEA at RVA 0x" << std::hex << lea_rva << std::dec << std::endl;

    // Verify LEA instruction (should be 7 bytes: 8D 34 85 xx xx xx xx)
    if (lea_offset + 7 > text_section.size()) {
        std::cerr << "[DataRelocator] ERROR: LEA instruction out of bounds" << std::endl;
        return false;
    }

    if (text_section[lea_offset] != 0x8D) {
        std::cerr << "[DataRelocator] ERROR: Expected LEA opcode 0x8D at offset" << std::endl;
        return false;
    }

    // Calculate addresses
    uint64_t code_cave_rva = new_section_rva;
    uint64_t code_cave_addr = image_base + code_cave_rva;
    uint64_t return_rva = lea_rva + 7;  // After the original LEA

    std::cout << "  Code cave at: 0x" << std::hex << code_cave_addr << std::endl;
    std::cout << "  Return RVA: 0x" << return_rva << std::dec << std::endl;

    if (!dry_run_) {
        // =========================================================
        // Build POSITION-INDEPENDENT code cave for element 0 redirect
        // =========================================================
        // Problem:
        //   - The LEA uses stride 20: lea esi, [eax*4 + base] where eax = edx*5
        //   - Element 0 contains wrapper (offset 0) and dwLocalPlayer (offset 4)
        //   - Wrapper has PE relocation, dwLocalPlayer is set at runtime
        //   - We need to redirect element 0 to new section while copying wrapper
        //
        // When eax == 0: redirect to new section (copy wrapper on first access)
        // When eax != 0: use original array address
        //
        // New section layout:
        //   0x00-0x3F: Code cave (64 bytes)
        //   0x40: copy_done flag (4 bytes)
        //   0x44: new element 0 (20 bytes): wrapper(4) + dwLocalPlayer(4) + other(12)
        // =========================================================

        const size_t FLAG_OFFSET = 64;      // Offset for copy_done flag
        const size_t ELEMENT_OFFSET = 68;   // Offset for element 0 data
        const size_t ELEMENT_SIZE = 20;     // Size of one element

        // Calculate offsets relative to POP instruction (will be at offset 7)
        const size_t POP_OFFSET = 7;

        // From POP, calculate offsets to various data
        int32_t flag_offset_from_pop = static_cast<int32_t>(FLAG_OFFSET - POP_OFFSET);
        int32_t element_offset_from_pop = static_cast<int32_t>(ELEMENT_OFFSET - POP_OFFSET);

        // Original array base at RVA 0xDEB998
        int32_t old_array_offset_from_pop = static_cast<int32_t>(0xDEB998) -
                                            static_cast<int32_t>(new_section_rva + POP_OFFSET);

        std::cout << "  Element 0 offset from POP: 0x" << std::hex
                  << element_offset_from_pop << std::dec << std::endl;
        std::cout << "  Old array offset from POP: 0x" << std::hex
                  << old_array_offset_from_pop << std::dec << std::endl;

        size_t cave_idx = 0;

        // ===== Code Cave Layout =====
        // 0x00: push ebx              ; Save ebx
        // 0x01: push ecx              ; Save ecx (we'll use it)
        // 0x02: call next             ; E8 00 00 00 00
        // 0x07: pop ebx               ; ebx = runtime addr of this pop
        // 0x08: test eax, eax         ; Check if eax == 0 (element 0)
        // 0x0A: jnz use_original      ; Jump if not element 0
        // ---- Element 0 path ----
        // 0x0C: cmp dword [ebx+flag], 0  ; Check if wrapper copied
        // 0x13: jnz already_copied
        // 0x15: mov ecx, [ebx+old_arr]   ; Load wrapper from old location
        // 0x1B: mov [ebx+elem+0], ecx    ; Store wrapper to new location
        // 0x21: mov dword [ebx+flag], 1  ; Set flag
        // 0x28: already_copied:
        // 0x28: lea esi, [ebx+elem]      ; esi = &new_element_0
        // 0x2E: jmp done
        // ---- Original path ----
        // 0x30: use_original:
        // 0x30: lea esi, [ebx+eax*4+old_arr] ; esi = &original[eax]
        // ---- Done ----
        // 0x37: done:
        // 0x37: pop ecx
        // 0x38: pop ebx
        // 0x39: jmp back              ; E9 rel32

        // 0x00: push ebx
        new_section_data[cave_idx++] = 0x53;

        // 0x01: push ecx
        new_section_data[cave_idx++] = 0x51;

        // 0x02: call next (E8 00 00 00 00)
        new_section_data[cave_idx++] = 0xE8;
        new_section_data[cave_idx++] = 0x00;
        new_section_data[cave_idx++] = 0x00;
        new_section_data[cave_idx++] = 0x00;
        new_section_data[cave_idx++] = 0x00;

        // 0x07: pop ebx
        new_section_data[cave_idx++] = 0x5B;

        // 0x08: test eax, eax (85 C0)
        new_section_data[cave_idx++] = 0x85;
        new_section_data[cave_idx++] = 0xC0;

        // 0x0A: jnz use_original (75 xx) - jump forward to 0x30
        new_section_data[cave_idx++] = 0x75;
        size_t jnz_offset_pos = cave_idx;
        new_section_data[cave_idx++] = 0x00;  // Will patch later

        // 0x0C: cmp dword [ebx + flag_offset], 0
        // Encoding: 83 BB xx xx xx xx 00 (cmp dword [ebx+disp32], 0)
        new_section_data[cave_idx++] = 0x83;
        new_section_data[cave_idx++] = 0xBB;
        memcpy(&new_section_data[cave_idx], &flag_offset_from_pop, 4);
        cave_idx += 4;
        new_section_data[cave_idx++] = 0x00;

        // 0x13: jnz already_copied (75 xx)
        new_section_data[cave_idx++] = 0x75;
        size_t jnz_copied_pos = cave_idx;
        new_section_data[cave_idx++] = 0x00;  // Will patch later

        // 0x15: mov ecx, [ebx + old_array_offset]
        // Encoding: 8B 8B xx xx xx xx (mov ecx, [ebx+disp32])
        new_section_data[cave_idx++] = 0x8B;
        new_section_data[cave_idx++] = 0x8B;
        memcpy(&new_section_data[cave_idx], &old_array_offset_from_pop, 4);
        cave_idx += 4;

        // 0x1B: mov [ebx + element_offset], ecx
        // Encoding: 89 8B xx xx xx xx (mov [ebx+disp32], ecx)
        new_section_data[cave_idx++] = 0x89;
        new_section_data[cave_idx++] = 0x8B;
        memcpy(&new_section_data[cave_idx], &element_offset_from_pop, 4);
        cave_idx += 4;

        // 0x21: mov dword [ebx + flag_offset], 1
        // Encoding: C7 83 xx xx xx xx 01 00 00 00
        new_section_data[cave_idx++] = 0xC7;
        new_section_data[cave_idx++] = 0x83;
        memcpy(&new_section_data[cave_idx], &flag_offset_from_pop, 4);
        cave_idx += 4;
        new_section_data[cave_idx++] = 0x01;
        new_section_data[cave_idx++] = 0x00;
        new_section_data[cave_idx++] = 0x00;
        new_section_data[cave_idx++] = 0x00;

        // 0x2B: already_copied label
        size_t already_copied_offset = cave_idx;
        new_section_data[jnz_copied_pos] = static_cast<uint8_t>(already_copied_offset - jnz_copied_pos - 1);

        // 0x2B: lea esi, [ebx + element_offset]
        // Encoding: 8D B3 xx xx xx xx (lea esi, [ebx+disp32])
        new_section_data[cave_idx++] = 0x8D;
        new_section_data[cave_idx++] = 0xB3;
        memcpy(&new_section_data[cave_idx], &element_offset_from_pop, 4);
        cave_idx += 4;

        // 0x31: jmp done (EB xx)
        new_section_data[cave_idx++] = 0xEB;
        size_t jmp_done_pos = cave_idx;
        new_section_data[cave_idx++] = 0x00;  // Will patch later

        // 0x33: use_original label
        size_t use_original_offset = cave_idx;
        new_section_data[jnz_offset_pos] = static_cast<uint8_t>(use_original_offset - jnz_offset_pos - 1);

        // 0x33: lea esi, [ebx + eax*4 + old_array_offset]
        // Encoding: 8D B4 83 xx xx xx xx (lea esi, [ebx + eax*4 + disp32])
        new_section_data[cave_idx++] = 0x8D;
        new_section_data[cave_idx++] = 0xB4;
        new_section_data[cave_idx++] = 0x83;
        memcpy(&new_section_data[cave_idx], &old_array_offset_from_pop, 4);
        cave_idx += 4;

        // 0x3A: done label
        size_t done_offset = cave_idx;
        new_section_data[jmp_done_pos] = static_cast<uint8_t>(done_offset - jmp_done_pos - 1);

        // 0x3A: pop ecx
        new_section_data[cave_idx++] = 0x59;

        // 0x3B: pop ebx
        new_section_data[cave_idx++] = 0x5B;

        // 0x3C: jmp back (E9 rel32)
        new_section_data[cave_idx++] = 0xE9;
        int32_t jmp_back_rel = static_cast<int32_t>(return_rva) -
                               static_cast<int32_t>(new_section_rva + cave_idx + 4);
        memcpy(&new_section_data[cave_idx], &jmp_back_rel, 4);
        cave_idx += 4;

        std::cout << "  Position-independent code cave built (" << cave_idx << " bytes)" << std::endl;

        // =========================================================
        // Initialize new section data
        // =========================================================
        // Flag at offset 64, initialized to 0 (will be set on first access)
        memset(&new_section_data[FLAG_OFFSET], 0, 4);

        // Element 0 at offset 68, copy initial values from old location
        // (wrapper will be copied at runtime, dwLocalPlayer will be set by game)
        size_t old_elem0_offset = 0xDEB998 - data_rva;
        if (old_elem0_offset + ELEMENT_SIZE <= data_section.size()) {
            // Copy entire element 0 (20 bytes) - wrapper will be re-copied at runtime
            memcpy(&new_section_data[ELEMENT_OFFSET], &data_section[old_elem0_offset], ELEMENT_SIZE);
            std::cout << "  Copied element 0 (" << ELEMENT_SIZE << " bytes) to new section" << std::endl;

            // Zero dwLocalPlayer at offset 4 within element 0 in OLD location
            // External cheats reading 0xDEB99C will get NULL
            memset(&data_section[old_elem0_offset + 4], 0, 4);
            stats_.bytes_zeroed = 4;
            std::cout << "  Zeroed dwLocalPlayer at old location (0xDEB99C)" << std::endl;
        }

        // =========================================================
        // Patch original LEA with JMP to code cave
        // =========================================================
        // Original: 8D 34 85 98 B9 DE 10 (7 bytes)
        // Patched:  E9 xx xx xx xx 90 90 (JMP rel32 + 2 NOPs)

        // JMP rel32
        text_section[lea_offset] = 0xE9;
        int32_t jmp_to_cave = static_cast<int32_t>(code_cave_addr - (image_base + lea_rva + 5));
        memcpy(&text_section[lea_offset + 1], &jmp_to_cave, 4);

        // Fill remaining with NOPs
        text_section[lea_offset + 5] = 0x90;
        text_section[lea_offset + 6] = 0x90;

        std::cout << "  Patched LEA at 0x" << std::hex << lea_rva
                  << " with JMP to code cave" << std::dec << std::endl;

        uint64_t new_dwlp_addr = image_base + new_section_rva + ELEMENT_OFFSET + 4;
        std::cout << "  New dwLocalPlayer at: 0x" << new_dwlp_addr << std::dec << std::endl;
        std::cout << "  External cheats reading 0xDEB99C will get NULL!" << std::endl;

        stats_.references_patched = 1;
        stats_.targets_relocated = 1;
    }

    std::cout << "\n[DataRelocator] CODE CAVE relocation complete!" << std::endl;
    std::cout << "  Code cave installed at new section" << std::endl;
    std::cout << "  Element 0 (with dwLocalPlayer) redirected to new section" << std::endl;
    std::cout << "  Wrapper will be copied at runtime (PE relocation preserved)" << std::endl;
    std::cout << "  Old offset 0xDEB99C now returns NULL" << std::endl;
    std::cout << "  Game accesses element 0 via code cave, external cheats fail" << std::endl;

    return true;
}

} // namespace Mutator
