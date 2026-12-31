#pragma once

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <system_error>
#include <vector>

// Returns an empty vector if the file can't be read completely.
inline std::vector<uint8_t> LoadFile(const std::filesystem::path& path)
{
    // This also fails for directories, which can be opened as a stream on Linux.
    std::error_code error;
    const auto size = std::filesystem::file_size(path, error);
    if (error)
    {
        return {};
    }

    std::ifstream stream(path, std::ios::binary);
    if (!stream.is_open())
    {
        return {};
    }

    std::vector<uint8_t> data(static_cast<size_t>(size));
    stream.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (static_cast<size_t>(stream.gcount()) != data.size())
    {
        return {};
    }

    return data;
}
