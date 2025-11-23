#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdio>
#include <cstdint>
#include <vector>

#include <stdexcept>
#include <cassert>

#include "include/capstone/capstone.h"

//its a PITA casting whichever way
struct MemoryAddress {
    std::size_t data;

    MemoryAddress() : data(0) {}
    MemoryAddress(std::size_t addr) : data(addr) {}
    MemoryAddress(void* ptr) : data(reinterpret_cast<std::size_t>(ptr)) {}

    operator std::size_t() const {
        return data;
    }

    operator void* () const {
        //explicitly returning nullptr silences warnings
        if (data == 0) { return nullptr; }
        return reinterpret_cast<void*>(data);
    }
    operator uint8_t* () const {
        if (data == 0) { return nullptr; }
        return reinterpret_cast<uint8_t*>(data);
    }
    MemoryAddress& operator=(std::size_t addr) {
        data = addr;
        return *this;
    }
    MemoryAddress& operator=(void* addr) {
        data = reinterpret_cast<std::size_t>(addr);
        return *this;
    }
};

struct DisassembledInstruction {
    MemoryAddress address;
    uint8_t size;
    using ins_id = uint32_t;
    ins_id id;
};

struct MemoryView {
    MemoryAddress address;
    std::size_t size;
    MemoryView() : address{ std::size_t(0) }, size{ 0 } {}
};

struct FunctionDisassemblyView {
    MemoryView memoryView;
    std::vector<DisassembledInstruction> instructions;

    FunctionDisassemblyView() : memoryView{}, instructions{} {}

    FunctionDisassemblyView(MemoryAddress funcPtr) {
        memoryView.address = funcPtr;

        csh handle;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
            printf("failed to init capstone\n");
            return;
        }

        const size_t MAX_CODE_SIZE = 1024 * 1024;
        const uint8_t* code = reinterpret_cast<const uint8_t*>(funcPtr.data);
        uint64_t current_address = funcPtr.data;

        cs_insn* insn;

        while (memoryView.size < MAX_CODE_SIZE) {
            size_t count = cs_disasm(handle,
                                     code + memoryView.size,
                                     MAX_CODE_SIZE - memoryView.size,
                                     current_address,
                                     1, &insn
            );

            if (count != 1) {
                break;
            }
            instructions.emplace_back(
                MemoryAddress(insn[0].address),
                (uint8_t)insn[0].size,
                insn[0].id
            );

            if (insn[0].id == X86_INS_RET) {
                memoryView.size += insn[0].size;
                cs_free(insn, 1);
                break;
            }

            memoryView.size += insn[0].size;
            current_address += insn[0].size;
            cs_free(insn, 1);
        }

        cs_close(&handle);
    }

    void Print() {
        if (instructions.empty()) {
            printf("function empty\n");
            return;
        }

        printf("---Disassembly(Addr:0x%llX, Size:%zu)---\n", memoryView.address.data, memoryView.size);

        csh handle;
        cs_err err;

        err = cs_open(CS_ARCH_X86, CS_MODE_64, &handle);
        if (err != CS_ERR_OK) {
            printf("ERROR: Failed to initialize Capstone for printing: %s\n", cs_strerror(err));
            return;
        }

        cs_insn* insn;

        for (const auto& instruction : instructions) {
            const uint8_t* code_ptr = instruction.address;

            size_t count = cs_disasm(handle,
                                     code_ptr,
                                     instruction.size,
                                     instruction.address,
                                     1,
                                     &insn);

            if (count == 1) {
                printf("0x%016llX: %-10s %s\n",
                       (uint64_t)insn[0].address,
                       insn[0].mnemonic,
                       insn[0].op_str
                );

                cs_free(insn, 1);
            }
            else {
                printf("Failed to re-disassemble instruction at 0x%llX\n", (uint64_t)instruction.address);
            }
        }

        cs_close(&handle);
        printf("---Disassembly End---\n");
    }
};

struct RuntimeGeneratedFunction {
    MemoryView memoryView;

    bool allocated = false;
    ~RuntimeGeneratedFunction() {
        if (allocated) {
            Free();
        }
    }

    MemoryAddress Allocate(std::size_t size) {
        memoryView.address = VirtualAlloc(
            nullptr,
            size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE
        );

        if (!memoryView.address) {
            printf("VirtualAlloc failed.\n");
            return nullptr;
        }
        allocated = true;

        memoryView.size = size;

        return memoryView.address;
    }
    void Free() {
        allocated = false;
        if (memoryView.address.data) {
            VirtualFree(memoryView.address, 0, MEM_RELEASE);
            memoryView.address = std::size_t(0);
            memoryView.size = 0;
        }
    }

    bool SpecializeFunction(FunctionDisassemblyView const& funcView, bool fixed_branch_value) {
        const std::vector<DisassembledInstruction>& instructions = funcView.instructions;
        if (instructions.empty()) {
            printf("Error: Disassembly view is empty.\n");
            return false;
        }

        const size_t MAX_ALLOC_SIZE = funcView.memoryView.size > 0 ? funcView.memoryView.size : 128;
        uint8_t* dest_code_ptr = Allocate(MAX_ALLOC_SIZE);
        size_t current_dest_offset = 0;

        auto it = instructions.begin();
        uint64_t selected_path_start_addr = 0;
        uint64_t epilogue_start_addr = 0;
        bool branch_found = false;

        for (; it != instructions.end(); ++it) {
            // Stop when we hit the conditional jump (JE)
            if (it->id == X86_INS_JE) {
                const uint8_t* bytes = reinterpret_cast<const uint8_t*>((void*)it->address);
                if (it->size < 2) return false;

                // JE can be short (0x74 offset8) or long (0x0F 0x84 offset32); capstone reported the size,
                // but we stored only the size and addr, so decode the offset from the bytes directly.
                int64_t relative_offset = 0;
                // handle short JE (0x74)
                if (bytes[0] == 0x74 && it->size >= 2) {
                    int8_t off8 = static_cast<int8_t>(bytes[1]);
                    relative_offset = off8;
                }
                // handle long JE (0x0F 0x84) with 4-byte offset
                else if (bytes[0] == 0x0F && bytes[1] == 0x84 && it->size >= 6) {
                    int32_t off32;
                    memcpy(&off32, bytes + 2, sizeof(int32_t));
                    relative_offset = off32;
                }
                else {
                    // fallback: try to interpret 1-byte offset (best effort)
                    int8_t off8 = static_cast<int8_t>(bytes[1]);
                    relative_offset = off8;
                }

                uint64_t next = it->address + it->size;
                uint64_t false_path_addr = next + static_cast<int64_t>(relative_offset);
                uint64_t true_path_addr = next;

                selected_path_start_addr = fixed_branch_value ? true_path_addr : false_path_addr;

                branch_found = true;
                ++it; // Move iterator past the JE instruction
                break;
            }

            // Copy prologue instruction bytes
            memcpy(dest_code_ptr + current_dest_offset, (void*)it->address, it->size);
            current_dest_offset += it->size;
        }

        if (!branch_found) {
            printf("Failed to find conditional branch (JE).\n");
            return false;
        }

        bool copying_path = false;

        for (; it != instructions.end(); ++it) {
            if (!copying_path && it->address == selected_path_start_addr) {
                copying_path = true;
            }

            if (copying_path) {
                // 2. Check for JMP: unconditional jump that usually jumps to the epilogue.
                if (it->id == X86_INS_JMP) {
                    const uint8_t* bytes = it->address;

                    // Distinguish between E9 (near, 5 bytes) and EB (short, 2 bytes)
                    if (bytes[0] == 0xE9 && it->size >= 5) {
                        int32_t relative_offset;
                        memcpy(&relative_offset, bytes + 1, sizeof(int32_t));
                        epilogue_start_addr = it->address + it->size + relative_offset;
                    }
                    else if (bytes[0] == 0xEB && it->size >= 2) {
                        int8_t relative_offset = static_cast<int8_t>(bytes[1]);
                        epilogue_start_addr = it->address + it->size + relative_offset;
                    }
                    else {
                        printf("Unsupported JMP form at 0x%llX (size %u, opcode 0x%02X).\n", it->address.data, it->size, bytes[0]);
                        Free();
                        return false;
                    }

                    break;
                }

                // 3. Check for RET: If the path ends naturally (without a jump)
                if (it->id == X86_INS_RET) {
                    // Copy the RET instruction and set the epilogue address to the next byte after RET
                    memcpy(dest_code_ptr + current_dest_offset, (void*)it->address, it->size);
                    current_dest_offset += it->size;
                    epilogue_start_addr = it->address + it->size;
                    break;
                }

                memcpy(dest_code_ptr + current_dest_offset, (void*)it->address, it->size);
                current_dest_offset += it->size;
            }
        }

        if (epilogue_start_addr == 0) {
            printf("Error: Failed to find the function epilogue address.\n");
            Free();
            return false;
        }

        while (it != instructions.end() && it->address < epilogue_start_addr) {
            ++it;
        }

        // Copy the remaining instructions (pop rdi, ret) from the epilogue start onwards
        for (; it != instructions.end(); ++it) {
            memcpy(dest_code_ptr + current_dest_offset, (void*)it->address, it->size);
            current_dest_offset += it->size;

            if (it->id == X86_INS_RET) {
                break;
            }
        }

        memoryView.size = current_dest_offset;

        printf("Successfully created specialized function at 0x%llX with size %zu bytes.\n", memoryView.address.data, memoryView.size);
        return true;
    }
};


MemoryAddress ResolveJumpStub(MemoryAddress stub_address) {
    const uint8_t* code_ptr = reinterpret_cast<uint8_t*>(stub_address.data);
    if (*code_ptr != 0xE9) {
        printf("Info: expected JMP (0xE9) opcode, found 0x%02X; returning original address.\n", *code_ptr);
        return stub_address;
    }

    const int32_t* signed_offset_ptr = reinterpret_cast<const int32_t*>(code_ptr + 1);
    int32_t signed_offset = *signed_offset_ptr;

    MemoryAddress next_instruction_address = stub_address.data + 5;

    MemoryAddress true_target_address = (std::size_t)next_instruction_address + (std::size_t)signed_offset;

    return true_target_address;
}

bool whichBranch = true;

int NonTrivialWork(bool branching, int x, int y) {
    if (branching) {
        return x + y;
    }
    else {
        return x - y;
    }
}

void PrintHex(uint64_t input) {
    printf("%llX", input);
}

void PrintBytes(uint8_t const* byte_ptr, std::size_t size) {

}

using GenerationFuncSignature = int(*)(bool, int, int);


int main() {

    MemoryAddress defaultAddress = NonTrivialWork;
    MemoryAddress realAddr = ResolveJumpStub(defaultAddress);

    FunctionDisassemblyView nontrivialworkAssemblyBlock{ realAddr };
    printf("assembly block size - %zu\n", nontrivialworkAssemblyBlock.memoryView.size);
    nontrivialworkAssemblyBlock.Print();

    {
        auto ret = NonTrivialWork(true, 5, 7);
        printf("result - %d\n", ret);
        ret = NonTrivialWork(false, 5, 7);
        printf("result - %d\n", ret);
    }
    {
        RuntimeGeneratedFunction branchCollapsedFunction{};
        if (branchCollapsedFunction.SpecializeFunction(nontrivialworkAssemblyBlock, true)) {
            FunctionDisassemblyView(branchCollapsedFunction.memoryView.address).Print();
            GenerationFuncSignature func = reinterpret_cast<GenerationFuncSignature>(branchCollapsedFunction.memoryView.address.data);
            auto ret = func(true, 5, 7);
            printf("result - %d\n", ret);
            ret = func(false, 5, 7);
            printf("result - %d\n", ret);
        }

        branchCollapsedFunction.Free();
    }
    {
        RuntimeGeneratedFunction branchCollapsedFunction{};
        if (branchCollapsedFunction.SpecializeFunction(nontrivialworkAssemblyBlock, false)) {
            FunctionDisassemblyView(branchCollapsedFunction.memoryView.address).Print();
            GenerationFuncSignature func = reinterpret_cast<GenerationFuncSignature>(branchCollapsedFunction.memoryView.address.data);
            auto ret = func(true, 5, 7);
            printf("result - %d\n", ret);
            ret = func(false, 5, 7);
            printf("result - %d\n", ret);
        }

        branchCollapsedFunction.Free();
    }

    return 0;
}
