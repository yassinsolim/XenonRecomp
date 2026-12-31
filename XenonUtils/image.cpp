#include "image.h"
#include "elf.h"
#include "xex.h"
#include <cassert>
#include <cstring>

void Image::Map(const std::string_view& name, size_t base, uint32_t size, uint8_t flags, uint8_t* data)
{
    sections.insert({ std::string(name), this->base + base,
        size, static_cast<SectionFlags>(flags), data });
}

const Section* Image::FindSection(size_t address) const
{
    auto section = sections.upper_bound(address);
    if (section == sections.begin())
    {
        return nullptr;
    }

    --section;
    return *section == address ? &*section : nullptr;
}

const void* Image::Find(size_t address) const
{
    const auto* section = FindSection(address);
    return section != nullptr ? section->data + (address - section->base) : nullptr;
}

const Section* Image::Find(const std::string_view& name) const
{
    for (const auto& section : sections)
    {
        if (section.name == name)
        {
            return &section;
        }
    }

    return nullptr;
}

Image Image::ParseImage(const uint8_t* data, size_t size)
{
    if (size < 4)
    {
        return {};
    }

    if (data[0] == ELFMAG0 && data[1] == ELFMAG1 && data[2] == ELFMAG2 && data[3] == ELFMAG3)
    {
        return ElfLoadImage(data, size);
    }
    else if (data[0] == 'X' && data[1] == 'E' && data[2] == 'X' && data[3] == '2')
    {
        return Xex2LoadImage(data, size);
    }

    return {};
}

Image ElfLoadImage(const uint8_t* data, size_t size)
{
    const auto* header = (elf32_hdr*)data;
    if (size < sizeof(elf32_hdr) || header->e_ident[EI_DATA] != 2)
    {
        return {};
    }

    Image image{};
    image.size = size;
    image.data = std::make_unique<uint8_t[]>(size);
    image.entry_point = ByteSwap(header->e_entry);
    memcpy(image.data.get(), data, size);

    const size_t stringTableIndex = ByteSwap(header->e_shstrndx);

    const size_t numSections = ByteSwap(header->e_shnum);
    const size_t numpSections = ByteSwap(header->e_phnum);

    const size_t sectionsOffset = ByteSwap(header->e_shoff);
    const size_t psectionsOffset = ByteSwap(header->e_phoff);
    if (sectionsOffset + numSections * sizeof(elf32_shdr) > size ||
        psectionsOffset + numpSections * sizeof(elf32_phdr) > size)
    {
        return {};
    }

    const auto* sections = (elf32_shdr*)(data + sectionsOffset);
    const auto* psections = (elf32_phdr*)(data + psectionsOffset);

    for (size_t i = 0; i < numpSections; i++)
    {
        if (psections[i].p_type == ByteSwap((Elf32_Word)PT_LOAD))
        {
            image.base = ByteSwap(psections[i].p_vaddr);
            break;
        }
    }

    const size_t stringTableOffset = stringTableIndex < numSections ? ByteSwap(sections[stringTableIndex].sh_offset) : size;

    for (size_t i = 0; i < numSections; i++)
    {
        const auto& section = sections[i];
        if (section.sh_type == ByteSwap((Elf32_Word)SHT_NULL) || section.sh_type == ByteSwap((Elf32_Word)SHT_NOBITS)) // no data in the file
        {
            continue;
        }

        uint8_t flags{};

        if (section.sh_flags & ByteSwap(SHF_EXECINSTR))
        {
            flags |= SectionFlags_Code;
        }

        const size_t nameOffset = stringTableOffset + ByteSwap(section.sh_name);
        std::string_view name;
        if (section.sh_name != 0 && nameOffset < size)
        {
            const auto* nameData = reinterpret_cast<const char*>(data + nameOffset);
            name = { nameData, strnlen(nameData, size - nameOffset) };
        }

        const auto rva = ByteSwap(section.sh_addr) - image.base;
        const size_t sectionOffset = ByteSwap(section.sh_offset);
        const size_t sectionSize = ByteSwap(section.sh_size);
        if (sectionOffset + sectionSize > size)
        {
            return {};
        }

        image.Map(name, rva, sectionSize, flags, image.data.get() + sectionOffset);
    }

    return image;
}
