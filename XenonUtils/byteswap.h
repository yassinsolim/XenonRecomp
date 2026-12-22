#pragma once 

#include <cstdint>
#include <cstring>
#include <type_traits>

// Reverses the bytes of the object representation, so floating point and enum types are supported too.
template<typename T>
inline T ByteSwap(T value)
{
    static_assert(std::is_trivially_copyable_v<T>, "ByteSwap needs a trivially copyable type.");
    static_assert(sizeof(T) == 1 || sizeof(T) == 2 || sizeof(T) == 4 || sizeof(T) == 8, "Unexpected byte size.");

    if constexpr (sizeof(T) == 2)
    {
        uint16_t bits;
        memcpy(&bits, &value, sizeof(bits));
        bits = __builtin_bswap16(bits);
        memcpy(&value, &bits, sizeof(bits));
    }
    else if constexpr (sizeof(T) == 4)
    {
        uint32_t bits;
        memcpy(&bits, &value, sizeof(bits));
        bits = __builtin_bswap32(bits);
        memcpy(&value, &bits, sizeof(bits));
    }
    else if constexpr (sizeof(T) == 8)
    {
        uint64_t bits;
        memcpy(&bits, &value, sizeof(bits));
        bits = __builtin_bswap64(bits);
        memcpy(&value, &bits, sizeof(bits));
    }

    return value;
}

template<typename T>
inline void ByteSwapInplace(T& value)
{
    value = ByteSwap(value);
}
