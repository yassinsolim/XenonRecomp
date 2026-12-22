#include "xdbf_wrapper.h"

#include <cstddef>
#include <cstring>

// The structures in the file have no alignment guarantees, so copy them out instead of accessing them in place.
template<typename T>
static T Load(const uint8_t* data)
{
    T value;
    memcpy(static_cast<void*>(&value), data, sizeof(T));
    return value;
}

static Achievement LoadAchievement(const XDBFWrapper& wrapper, EXDBFLanguage language, const XACHEntry& entry)
{
    Achievement achievement{};
    achievement.ID = entry.AchievementID;
    achievement.Name = wrapper.GetString(language, entry.NameID);
    achievement.UnlockedDesc = wrapper.GetString(language, entry.UnlockedDescID);
    achievement.LockedDesc = wrapper.GetString(language, entry.LockedDescID);
    achievement.Score = entry.Gamerscore;

    const auto imageBlock = wrapper.GetResource(XDBF_SPA_NAMESPACE_IMAGE, entry.ImageID);

    if (imageBlock)
    {
        achievement.pImageBuffer = imageBlock.pBuffer;
        achievement.ImageBufferSize = imageBlock.BufferSize;
    }

    return achievement;
}

// Calls the function for each achievement until it returns false.
template<typename TFunction>
static void ForEachAchievement(const XDBFWrapper& wrapper, const TFunction& function)
{
    const auto block = wrapper.GetResource(XDBF_SPA_NAMESPACE_METADATA, XACH_SIGNATURE);

    if (!block || block.BufferSize < sizeof(XACHHeader))
        return;

    const size_t count = Load<be<uint16_t>>(block.pBuffer + offsetof(XACHHeader, AchievementCount));
    size_t offset = sizeof(XACHHeader);

    for (size_t i = 0; i < count && block.BufferSize - offset >= sizeof(XACHEntry); i++)
    {
        if (!function(Load<XACHEntry>(block.pBuffer + offset)))
            return;

        offset += sizeof(XACHEntry);
    }
}

XDBFWrapper::XDBFWrapper(const uint8_t* buffer, size_t bufferSize)
{
    if (!buffer || bufferSize <= sizeof(XDBFHeader))
        return;

    const auto header = Load<XDBFHeader>(buffer);

    if (header.Signature != XDBF_SIGNATURE)
        return;

    // The tables are allocated for the table lengths, and only the first entries of them are in use.
    const uint64_t entryTableSize = uint64_t(header.EntryTableLength) * sizeof(XDBFEntry);
    const uint64_t freeSpaceTableSize = uint64_t(header.FreeSpaceTableLength) * sizeof(XDBFFreeSpaceEntry);

    if (header.EntryCount > header.EntryTableLength || entryTableSize + freeSpaceTableSize > bufferSize - sizeof(XDBFHeader))
        return;

    pBuffer = buffer;
    BufferSize = bufferSize;
    pHeader = reinterpret_cast<const XDBFHeader*>(buffer);
    pEntries = reinterpret_cast<const XDBFEntry*>(buffer + sizeof(XDBFHeader));
    pFiles = reinterpret_cast<const XDBFFreeSpaceEntry*>(buffer + sizeof(XDBFHeader) + entryTableSize);
    pContent = buffer + sizeof(XDBFHeader) + entryTableSize + freeSpaceTableSize;
}

XDBFBlock XDBFWrapper::GetResource(EXDBFNamespace ns, uint64_t id) const
{
    if (!pBuffer)
        return {};

    const size_t count = Load<XDBFHeader>(pBuffer).EntryCount;
    const size_t contentSize = BufferSize - (pContent - pBuffer);
    auto entry = pBuffer + sizeof(XDBFHeader);

    for (size_t i = 0; i < count; i++, entry += sizeof(XDBFEntry))
    {
        if (Load<be<EXDBFNamespace>>(entry + offsetof(XDBFEntry, NamespaceID)) != ns ||
            Load<be<uint64_t>>(entry + offsetof(XDBFEntry, ResourceID)) != id)
        {
            continue;
        }

        const size_t offset = Load<be<uint32_t>>(entry + offsetof(XDBFEntry, Offset));
        const size_t length = Load<be<uint32_t>>(entry + offsetof(XDBFEntry, Length));

        if (offset > contentSize || length > contentSize - offset)
            return {};

        return { pContent + offset, length };
    }

    return {};
}

std::string XDBFWrapper::GetString(EXDBFLanguage language, uint16_t id) const
{
    const auto block = GetResource(XDBF_SPA_NAMESPACE_STRING_TABLE, (uint64_t)language);

    if (!block || block.BufferSize < sizeof(XSTRHeader))
        return "";

    const size_t count = Load<be<uint16_t>>(block.pBuffer + offsetof(XSTRHeader, StringCount));
    size_t offset = sizeof(XSTRHeader);

    for (size_t i = 0; i < count && block.BufferSize - offset >= sizeof(XSTREntry); i++)
    {
        const auto entry = Load<XSTREntry>(block.pBuffer + offset);
        offset += sizeof(XSTREntry);

        const size_t length = entry.Length;
        if (length > block.BufferSize - offset)
            break;

        if (entry.ID == id)
            return std::string(reinterpret_cast<const char*>(block.pBuffer + offset), length);

        offset += length;
    }

    return "";
}

std::vector<Achievement> XDBFWrapper::GetAchievements(EXDBFLanguage language) const
{
    std::vector<Achievement> result;

    ForEachAchievement(*this, [&](const XACHEntry& entry)
    {
        result.push_back(LoadAchievement(*this, language, entry));
        return true;
    });

    return result;
}

Achievement XDBFWrapper::GetAchievement(EXDBFLanguage language, uint16_t id) const
{
    Achievement result{};

    ForEachAchievement(*this, [&](const XACHEntry& entry)
    {
        if (entry.AchievementID != id)
            return true;

        result = LoadAchievement(*this, language, entry);
        return false;
    });

    return result;
}
