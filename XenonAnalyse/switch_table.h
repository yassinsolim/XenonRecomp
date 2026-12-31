#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

struct Image;

#define SWITCH_ABSOLUTE 0
#define SWITCH_COMPUTED 1
#define SWITCH_BYTEOFFSET 2
#define SWITCH_SHORTOFFSET 3
#define SWITCH_TYPE_COUNT 4

struct SwitchTable
{
    std::vector<size_t> labels{};
    size_t base{};
    size_t defaultLabel{};
    uint32_t r{};
    uint32_t type{};
};

// Returns the jump tables of all code sections, grouped by type.
std::vector<SwitchTable> FindSwitchTables(const Image& image);
