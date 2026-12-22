#include "test.h"
#include <function.h>
#include <image.h>
#include <switch_table.h>
#include <xbox.h>
#include <cstring>

static constexpr uint32_t Base = 0x82000000;

// Analyzes the function at index, which only has size bytes left before the end of the section.
static Function Analyze(std::vector<uint32_t> code, size_t index, size_t size)
{
    for (auto& word : code)
    {
        word = ByteSwap(word);
    }

    return Function::Analyze(code.data() + index, size, Base + index * 4);
}

static Image MakeImage(const std::vector<uint32_t>& code)
{
    Image image;
    image.base = Base;
    image.size = uint32_t(code.size() * 4);
    image.data = std::make_unique<uint8_t[]>(image.size);
    for (size_t i = 0; i < code.size(); i++)
    {
        const uint32_t word = ByteSwap(code[i]);
        memcpy(image.data.get() + i * 4, &word, 4);
    }

    image.Map(".text", 0, image.size, SectionFlags_Code, image.data.get());
    return image;
}

TEST(AnalyzeBranchToNextInstruction)
{
    const auto function = Analyze({
        0x41820004,   // beq +4
        0x38600001,   // li  r3, 1
        0x38800002,   // li  r4, 2
        0x4E800020 }, // blr
        0, 16);

    CHECK(function.base == Base);
    CHECK(function.size == 16);
}

TEST(AnalyzeConditionalReturn)
{
    // bdzlr, bdnzlr and beqlr
    for (const uint32_t instruction : { 0x4E400020, 0x4E000020, 0x4D820020 })
    {
        const auto function = Analyze({
            instruction,
            0x38600001,   // li  r3, 1
            0x4E800020 }, // blr
            0, 12);

        CHECK(function.size == 12);
    }
}

TEST(AnalyzeConditionalBranchBeforeFunction)
{
    // The first instruction belongs to another function, which continues after this one.
    const auto function = Analyze({
        0x4800000C,   // b   +0xC
        0x4182FFFC,   // beq -4
        0x4E800020,   // blr
        0x38600001,   // li  r3, 1
        0x4E800020 }, // blr
        1, 16);

    CHECK(function.size == 8);
}

TEST(AnalyzeStopsAtTheEndOfTheCode)
{
    const std::vector<uint32_t> code =
    {
        0x60000000, // nop
        0x60000000, // nop
        0x60000000, // nop, not a part of the code
        0x4E800020, // blr
    };
    CHECK(Analyze(code, 0, 8).size == 8);

    // The second instruction makes this a different kind of function, but only if there is one.
    CHECK(Analyze({ 0x4E800020, 0x48000004 }, 0, 4).size == 4);
}

static std::vector<uint32_t> MakeSwitch(uint32_t tableAddress)
{
    return
    {
        0x2B0B0001,                           // cmplwi cr6, r11, 1
        0x41990024,                           // bgt    cr6, +0x24
        0x3D800000 | (tableAddress >> 16),    // lis    r12, table
        0x398C0000 | (tableAddress & 0xFFFF), // addi   r12, r12, table
        0x5560103A,                           // slwi   r0, r11, 2
        0x7C0C002E,                           // lwzx   r0, r12, r0
        0x7C0903A6,                           // mtctr  r0
        0x4E800420,                           // bctr
        Base + 0x28,
        Base + 0x2C,
        0x4E800020,                           // blr
        0x4E800020,                           // blr
    };
}

TEST(SwitchTableAbsolute)
{
    const auto tables = FindSwitchTables(MakeImage(MakeSwitch(Base + 0x20)));

    CHECK(tables.size() == 1);
    if (tables.size() == 1)
    {
        CHECK(tables[0].type == SWITCH_ABSOLUTE);
        CHECK(tables[0].base == Base + 0x08);
        CHECK(tables[0].defaultLabel == Base + 0x28);
        CHECK(tables[0].r == 11);
        CHECK((tables[0].labels == std::vector<size_t>{ Base + 0x28, Base + 0x2C }));
    }
}

TEST(SwitchTableOutsideSection)
{
    // The second label would be read from after the section.
    CHECK(FindSwitchTables(MakeImage(MakeSwitch(Base + 0x2C))).empty());
    CHECK(FindSwitchTables(MakeImage(MakeSwitch(Base + 0x30))).empty());
    CHECK(FindSwitchTables(MakeImage(MakeSwitch(0x70000000))).empty());
}

TEST(SwitchTableAtSectionBounds)
{
    // The range check is missing, and there is nothing before the jump to look for it.
    auto code = MakeSwitch(Base + 0x18);
    code.erase(code.begin(), code.begin() + 2);
    CHECK(FindSwitchTables(MakeImage(code)).empty());

    // The section ends in the middle of the pattern.
    code = MakeSwitch(Base);
    code.resize(5);
    CHECK(FindSwitchTables(MakeImage(code)).empty());
}
