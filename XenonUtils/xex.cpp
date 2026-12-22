#include "xex.h"
#include "image.h"
#include <algorithm>
#include <cstring>
#include <vector>
#include <unordered_map>
#include <aes.hpp>
#include <xex_patcher.h>

#define STRINGIFY(X) #X
#define XE_EXPORT(MODULE, ORDINAL, NAME, TYPE) { (ORDINAL), "__imp__" STRINGIFY(NAME) }

#ifndef _WIN32

typedef struct _IMAGE_DOS_HEADER { 
    uint16_t   e_magic;                
    uint16_t   e_cblp;                 
    uint16_t   e_cp;                   
    uint16_t   e_crlc;                 
    uint16_t   e_cparhdr;              
    uint16_t   e_minalloc;             
    uint16_t   e_maxalloc;             
    uint16_t   e_ss;                   
    uint16_t   e_sp;                   
    uint16_t   e_csum;                 
    uint16_t   e_ip;                   
    uint16_t   e_cs;                   
    uint16_t   e_lfarlc;               
    uint16_t   e_ovno;                 
    uint16_t   e_res[4];               
    uint16_t   e_oemid;                
    uint16_t   e_oeminfo;              
    uint16_t   e_res2[10];             
    uint32_t   e_lfanew;               
} IMAGE_DOS_HEADER, * PIMAGE_DOS_HEADER;

typedef struct _IMAGE_FILE_HEADER {
    uint16_t   Machine;
    uint16_t   NumberOfSections;
    uint32_t   TimeDateStamp;
    uint32_t   PointerToSymbolTable;
    uint32_t   NumberOfSymbols;
    uint16_t   SizeOfOptionalHeader;
    uint16_t   Characteristics;
} IMAGE_FILE_HEADER, * PIMAGE_FILE_HEADER;

typedef struct _IMAGE_DATA_DIRECTORY {
    uint32_t   VirtualAddress;
    uint32_t   Size;
} IMAGE_DATA_DIRECTORY, * PIMAGE_DATA_DIRECTORY;

#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES    16

typedef struct _IMAGE_OPTIONAL_HEADER {
    uint16_t   Magic;
    uint8_t    MajorLinkerVersion;
    uint8_t    MinorLinkerVersion;
    uint32_t   SizeOfCode;
    uint32_t   SizeOfInitializedData;
    uint32_t   SizeOfUninitializedData;
    uint32_t   AddressOfEntryPoint;
    uint32_t   BaseOfCode;
    uint32_t   BaseOfData;
    uint32_t   ImageBase;
    uint32_t   SectionAlignment;
    uint32_t   FileAlignment;
    uint16_t   MajorOperatingSystemVersion;
    uint16_t   MinorOperatingSystemVersion;
    uint16_t   MajorImageVersion;
    uint16_t   MinorImageVersion;
    uint16_t   MajorSubsystemVersion;
    uint16_t   MinorSubsystemVersion;
    uint32_t   Win32VersionValue;
    uint32_t   SizeOfImage;
    uint32_t   SizeOfHeaders;
    uint32_t   CheckSum;
    uint16_t   Subsystem;
    uint16_t   DllCharacteristics;
    uint32_t   SizeOfStackReserve;
    uint32_t   SizeOfStackCommit;
    uint32_t   SizeOfHeapReserve;
    uint32_t   SizeOfHeapCommit;
    uint32_t   LoaderFlags;
    uint32_t   NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} IMAGE_OPTIONAL_HEADER32, * PIMAGE_OPTIONAL_HEADER32;

typedef struct _IMAGE_NT_HEADERS {
    uint32_t Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER32 OptionalHeader;
} IMAGE_NT_HEADERS32, * PIMAGE_NT_HEADERS32;

#define IMAGE_SIZEOF_SHORT_NAME              8

typedef struct _IMAGE_SECTION_HEADER {
    uint8_t    Name[IMAGE_SIZEOF_SHORT_NAME];
    union {
        uint32_t   PhysicalAddress;
        uint32_t   VirtualSize;
    } Misc;
    uint32_t   VirtualAddress;
    uint32_t   SizeOfRawData;
    uint32_t   PointerToRawData;
    uint32_t   PointerToRelocations;
    uint32_t   PointerToLinenumbers;
    uint16_t   NumberOfRelocations;
    uint16_t   NumberOfLinenumbers;
    uint32_t   Characteristics;
} IMAGE_SECTION_HEADER, * PIMAGE_SECTION_HEADER;

#define IMAGE_SCN_CNT_CODE                   0x00000020

#endif

std::unordered_map<size_t, const char*> XamExports = 
{
    #include "xbox/xam_table.inc"
};

std::unordered_map<size_t, const char*> XboxKernelExports =
{
    #include "xbox/xboxkrnl_table.inc"
};

Image Xex2LoadImage(const uint8_t* data, size_t dataSize)
{
    if (!isXexHeaderInBounds(data, dataSize))
    {
        return {};
    }

    auto* header = reinterpret_cast<const Xex2Header*>(data);
    auto* security = reinterpret_cast<const Xex2SecurityInfo*>(data + header->securityOffset);
    const auto* fileFormatInfo = getOptHeader<Xex2OptFileFormatInfo>(data, dataSize, XEX_HEADER_FILE_FORMAT_INFO);

    Image image{};
    std::unique_ptr<uint8_t[]> result{};
    const size_t imageSize = security->imageSize;

    if (fileFormatInfo == nullptr || imageSize > XexMaxImageSize)
    {
        return {};
    }

    const size_t formatInfoSize = data + dataSize - reinterpret_cast<const uint8_t*>(fileFormatInfo);
    const uint8_t* srcData = data + header->headerSize;
    const size_t srcSize = dataSize - header->headerSize;

    // Decrypt image
    std::unique_ptr<uint8_t[]> decryptedData;
    if (fileFormatInfo->encryptionType == XEX_ENCRYPTION_NORMAL)
    {
        constexpr uint32_t KeySize = 16;
        AES_ctx aesContext;

        uint8_t decryptedKey[KeySize];
        memcpy(decryptedKey, security->aesKey, KeySize);
        AES_init_ctx_iv(&aesContext, Xex2RetailKey, AESBlankIV);
        AES_CBC_decrypt_buffer(&aesContext, decryptedKey, KeySize);

        decryptedData = std::make_unique<uint8_t[]>(srcSize);
        memcpy(decryptedData.get(), srcData, srcSize);
        AES_init_ctx_iv(&aesContext, decryptedKey, AESBlankIV);
        AES_CBC_decrypt_buffer(&aesContext, decryptedData.get(), srcSize & ~size_t(AES_BLOCKLEN - 1));

        srcData = decryptedData.get();
    }

    // Decompress image
    if (fileFormatInfo->compressionType == XEX_COMPRESSION_NONE)
    {
        if (imageSize > srcSize)
        {
            return {};
        }

        result = std::make_unique<uint8_t[]>(imageSize);
        memcpy(result.get(), srcData, imageSize);
    }
    else if (fileFormatInfo->compressionType == XEX_COMPRESSION_BASIC)
    {
        if (fileFormatInfo->infoSize < sizeof(Xex2OptFileFormatInfo) || fileFormatInfo->infoSize > formatInfoSize)
        {
            return {};
        }

        auto* blocks = reinterpret_cast<const Xex2FileBasicCompressionBlock*>(fileFormatInfo + 1);
        const size_t numBlocks = (fileFormatInfo->infoSize - sizeof(Xex2OptFileFormatInfo)) / sizeof(Xex2FileBasicCompressionBlock);

        size_t compressedSize = 0;
        size_t decompressedSize = 0;
        for (size_t i = 0; i < numBlocks; i++)
        {
            compressedSize += blocks[i].dataSize;
            decompressedSize += size_t(blocks[i].dataSize) + blocks[i].zeroSize;
        }

        if (compressedSize > srcSize || decompressedSize > XexMaxImageSize)
        {
            return {};
        }

        // Zero initialized, only the data has to be copied.
        result = std::make_unique<uint8_t[]>(std::max(imageSize, decompressedSize));
        auto* destData = result.get();

        for (size_t i = 0; i < numBlocks; i++)
        {
            memcpy(destData, srcData, blocks[i].dataSize);

            srcData += blocks[i].dataSize;
            destData += size_t(blocks[i].dataSize) + blocks[i].zeroSize;
        }
    }
    else if (fileFormatInfo->compressionType == XEX_COMPRESSION_NORMAL)
    {
        if (sizeof(Xex2OptFileFormatInfo) + sizeof(Xex2FileNormalCompressionInfo) > formatInfoSize)
        {
            return {};
        }

        result = std::make_unique<uint8_t[]>(imageSize);

        const auto* compressionInfo = reinterpret_cast<const Xex2FileNormalCompressionInfo*>(fileFormatInfo + 1);
        if (!xexDecompressNormal(*compressionInfo, srcData, srcSize, result.get(), imageSize))
        {
            return {};
        }
    }
    else
    {
        return {};
    }

    image.data = std::move(result);
    image.size = security->imageSize;

    // Map image
    if (sizeof(IMAGE_DOS_HEADER) > image.size)
    {
        return {};
    }

    const auto* dosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(image.data.get());
    const size_t ntHeadersOffset = uint32_t(dosHeader->e_lfanew);
    if (ntHeadersOffset + sizeof(IMAGE_NT_HEADERS32) > image.size)
    {
        return {};
    }

    const auto* ntHeaders = reinterpret_cast<IMAGE_NT_HEADERS32*>(image.data.get() + ntHeadersOffset);

    image.base = security->loadAddress;
    if (const auto* baseAddress = getOptHeader<be<uint32_t>>(data, dataSize, XEX_HEADER_IMAGE_BASE_ADDRESS))
    {
        image.base = *baseAddress;
    }
    if (const auto* entryPoint = getOptHeader<be<uint32_t>>(data, dataSize, XEX_HEADER_ENTRY_POINT))
    {
        image.entry_point = *entryPoint;
    }

    const size_t numSections = ntHeaders->FileHeader.NumberOfSections;
    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(ntHeaders + 1);
    if (ntHeadersOffset + sizeof(IMAGE_NT_HEADERS32) + numSections * sizeof(IMAGE_SECTION_HEADER) > image.size)
    {
        return {};
    }

    for (size_t i = 0; i < numSections; i++)
    {
        const auto& section = sections[i];
        // Sections that are stripped from the image, like .reloc, can still have a header.
        if (section.VirtualAddress >= image.size)
        {
            continue;
        }

        uint8_t flags{};
        if (section.Characteristics & IMAGE_SCN_CNT_CODE)
        {
            flags |= SectionFlags_Code;
        }

        // The name is not terminated if it uses all 8 characters.
        const auto* name = reinterpret_cast<const char*>(section.Name);
        image.Map({ name, strnlen(name, sizeof(section.Name)) }, section.VirtualAddress,
            std::min<uint32_t>(section.Misc.VirtualSize, image.size - section.VirtualAddress), flags, image.data.get() + section.VirtualAddress);
    }

    if (const auto* imports = getOptHeader<Xex2ImportHeader>(data, dataSize, XEX_HEADER_IMPORT_LIBRARIES))
    {
        const uint8_t* dataEnd = data + dataSize;
        const auto* pStrTable = reinterpret_cast<const char*>(imports + 1);
        const size_t stringTableSize = imports->sizeOfStringTable;
        const auto* library = reinterpret_cast<const uint8_t*>(pStrTable);
        if (stringTableSize > size_t(dataEnd - library))
        {
            return {};
        }

        library += stringTableSize;

        std::vector<std::string_view> stringTable;
        size_t paddedStringOffset = 0;
        for (size_t i = 0; i < imports->numImports; i++)
        {
            if (paddedStringOffset >= stringTableSize)
            {
                return {};
            }

            const char* string = pStrTable + paddedStringOffset;
            stringTable.emplace_back(string, strnlen(string, stringTableSize - paddedStringOffset));

            // pad the offset to the next multiple of 4
            paddedStringOffset += ((stringTable.back().length() + 1) + 3) & ~3;
        }

        for (size_t i = 0; i < stringTable.size(); i++)
        {
            if (sizeof(Xex2ImportLibrary) > size_t(dataEnd - library))
            {
                return {};
            }

            const size_t numberOfImports = reinterpret_cast<const Xex2ImportLibrary*>(library)->numberOfImports;
            library += sizeof(Xex2ImportLibrary);
            if (numberOfImports * sizeof(Xex2ImportDescriptor) > size_t(dataEnd - library))
            {
                return {};
            }

            const auto* descriptors = reinterpret_cast<const Xex2ImportDescriptor*>(library);
            library += numberOfImports * sizeof(Xex2ImportDescriptor);

            static std::unordered_map<size_t, const char*> DummyExports;
            const std::unordered_map<size_t, const char*>* names = &DummyExports;

            if (stringTable[i] == "xam.xex")
            {
                names = &XamExports;
            }
            else if (stringTable[i] == "xboxkrnl.exe")
            {
                names = &XboxKernelExports;
            }

            for (size_t im = 0; im < numberOfImports; im++)
            {
                const size_t thunkAddress = descriptors[im].firstThunk;
                const size_t thunkOffset = thunkAddress - image.base;
                if (thunkAddress < image.base || thunkOffset + sizeof(Xex2ThunkData) > image.size)
                {
                    return {};
                }

                auto* originalData = reinterpret_cast<Xex2ThunkData*>(image.data.get() + thunkOffset);
                originalData->data = ByteSwap(originalData->data);

                if (originalData->originalData.type != 0)
                {
                    uint32_t thunk[4] = { 0x00000060, 0x00000060, 0x00000060, 0x2000804E };
                    if (thunkOffset + sizeof(thunk) > image.size)
                    {
                        return {};
                    }

                    auto name = names->find(originalData->originalData.ordinal);
                    if (name != names->end())
                    {
                        image.symbols.insert({ name->second, thunkAddress, sizeof(thunk), Symbol_Function });
                    }

                    memcpy(originalData, thunk, sizeof(thunk));
                }
            }
        }
    }

    return image;
}
