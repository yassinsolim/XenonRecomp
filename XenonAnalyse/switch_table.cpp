#include "switch_table.h"
#include <algorithm>
#include <iterator>
#include <byteswap.h>
#include <disasm.h>
#include <image.h>
#include <xbox.h>

static constexpr size_t MaxPatternCount = 8;

struct SwitchPattern
{
    uint32_t type;
    size_t count;
    int instructions[MaxPatternCount];
};

// Every pattern starts with the LIS and ADDI that load the address of the table.
static constexpr SwitchPattern SwitchPatterns[] =
{
    {
        SWITCH_ABSOLUTE, 6,
        {
            PPC_INST_LIS,
            PPC_INST_ADDI,
            PPC_INST_RLWINM,
            PPC_INST_LWZX,
            PPC_INST_MTCTR,
            PPC_INST_BCTR,
        }
    },
    {
        SWITCH_COMPUTED, 8,
        {
            PPC_INST_LIS,
            PPC_INST_ADDI,
            PPC_INST_LBZX,
            PPC_INST_RLWINM,
            PPC_INST_LIS,
            PPC_INST_ADDI,
            PPC_INST_ADD,
            PPC_INST_MTCTR,
        }
    },
    {
        SWITCH_BYTEOFFSET, 7,
        {
            PPC_INST_LIS,
            PPC_INST_ADDI,
            PPC_INST_LBZX,
            PPC_INST_LIS,
            PPC_INST_ADDI,
            PPC_INST_ADD,
            PPC_INST_MTCTR,
        }
    },
    {
        SWITCH_SHORTOFFSET, 8,
        {
            PPC_INST_LIS,
            PPC_INST_ADDI,
            PPC_INST_RLWINM,
            PPC_INST_LHZX,
            PPC_INST_LIS,
            PPC_INST_ADDI,
            PPC_INST_ADD,
            PPC_INST_MTCTR,
        }
    },
};

// Address loaded by a pair of LIS and ADDI
static uint32_t ReadAddress(const uint32_t* code, size_t base)
{
    ppc_insn insn;
    ppc::Disassemble(code, base, insn);
    const uint32_t address = insn.operands[1] << 16;

    ppc::Disassemble(code + 1, base + 4, insn);
    return address + insn.operands[2];
}

// Returns false if the table isn't entirely inside a section
template<typename T>
static bool ReadLabels(const Image& image, SwitchTable& table, uint32_t tableAddress, uint32_t base, uint32_t shift)
{
    const auto* section = image.FindSection(tableAddress);
    if (section == nullptr)
    {
        return false;
    }

    const size_t offset = tableAddress - section->base;
    if (table.labels.size() * sizeof(T) > section->size - offset)
    {
        return false;
    }

    const auto* offsets = reinterpret_cast<const T*>(section->data + offset);
    for (size_t i = 0; i < table.labels.size(); i++)
    {
        table.labels[i] = base + (uint32_t(offsets[i]) << shift);
    }

    return true;
}

static bool ReadTable(const Image& image, const uint32_t* code, SwitchTable& table)
{
    const uint32_t tableAddress = ReadAddress(code, table.base);

    switch (table.type)
    {
    case SWITCH_ABSOLUTE:
        return ReadLabels<be<uint32_t>>(image, table, tableAddress, 0, 0);

    case SWITCH_COMPUTED:
    {
        ppc_insn insn;
        ppc::Disassemble(code + 3, table.base + 0x0C, insn);
        return ReadLabels<uint8_t>(image, table, tableAddress, ReadAddress(code + 4, table.base + 0x10), insn.operands[2]);
    }

    case SWITCH_BYTEOFFSET:
        return ReadLabels<uint8_t>(image, table, tableAddress, ReadAddress(code + 3, table.base + 0x0C), 0);

    case SWITCH_SHORTOFFSET:
        return ReadLabels<be<uint16_t>>(image, table, tableAddress, ReadAddress(code + 4, table.base + 0x10), 0);
    }

    return false;
}

// Looks for the range check before the jump. The index is the amount of instructions before it in the section.
static bool ScanTable(const uint32_t* code, size_t index, size_t base, SwitchTable& table)
{
    ppc_insn insn;
    uint32_t cr{ (uint32_t)-1 };
    const size_t count = std::min<size_t>(index + 1, 32);
    for (size_t i = 0; i < count; i++)
    {
        ppc::Disassemble(code - i, base - (4 * i), insn);
        if (insn.opcode == nullptr)
        {
            continue;
        }

        if (cr == -1 && (insn.opcode->id == PPC_INST_BGT || insn.opcode->id == PPC_INST_BGTLR || insn.opcode->id == PPC_INST_BLE || insn.opcode->id == PPC_INST_BLELR))
        {
            cr = insn.operands[0];
            if (insn.opcode->operands[1] != 0)
            {
                table.defaultLabel = insn.operands[1];
            }
        }
        else if (cr != -1)
        {
            if (insn.opcode->id == PPC_INST_CMPLWI && insn.operands[0] == cr)
            {
                table.r = insn.operands[1];
                table.labels.resize(insn.operands[2] + 1);
                table.base = base;
                return true;
            }
        }
    }

    return false;
}

static const SwitchPattern* FindPattern(const uint32_t* code, size_t count)
{
    // Each instruction is only decoded once, when a pattern gets that far.
    int instructions[MaxPatternCount];
    size_t decodedCount = 0;

    for (const auto& pattern : SwitchPatterns)
    {
        if (pattern.count > count)
        {
            continue;
        }

        size_t i = 0;
        for (; i < pattern.count; i++)
        {
            if (i == decodedCount)
            {
                ppc_insn insn;
                ppc::Disassemble(&code[i], 0, insn);
                instructions[decodedCount++] = insn.opcode != nullptr ? int(insn.opcode->id) : -1;
            }

            if (instructions[i] != pattern.instructions[i])
            {
                break;
            }
        }

        if (i == pattern.count)
        {
            return &pattern;
        }
    }

    return nullptr;
}

std::vector<SwitchTable> FindSwitchTables(const Image& image)
{
    std::vector<SwitchTable> tables[SWITCH_TYPE_COUNT];

    for (const auto& section : image.sections)
    {
        if (!(section.flags & SectionFlags_Code))
        {
            continue;
        }

        const auto* code = reinterpret_cast<const uint32_t*>(section.data);
        const size_t count = section.size / sizeof(uint32_t);
        for (size_t i = 0; i < count; i++)
        {
            // Disassembling is slow, skip everything that isn't ADDIS, which LIS is an alias of.
            if (PPC_OP(ByteSwap(code[i])) != 15)
            {
                continue;
            }

            const auto* pattern = FindPattern(&code[i], count - i);
            if (pattern == nullptr)
            {
                continue;
            }

            SwitchTable table{};
            table.type = pattern->type;
            if (ScanTable(&code[i], i, section.base + i * sizeof(uint32_t), table) && ReadTable(image, &code[i], table))
            {
                tables[table.type].emplace_back(std::move(table));
            }
        }
    }

    std::vector<SwitchTable> result;
    for (auto& typeTables : tables)
    {
        result.insert(result.end(), std::make_move_iterator(typeTables.begin()), std::make_move_iterator(typeTables.end()));
    }

    return result;
}
