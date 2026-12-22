#include "test.h"
#include <image.h>
#include <xex.h>
#include <xex_patcher.h>
#include <aes.hpp>
#include <TinySHA1.hpp>
#include <algorithm>
#include <cstring>

using Bytes = std::vector<uint8_t>;

static constexpr uint32_t ImageBase = 0x82000000;
static constexpr uint32_t ImageSize = 0x400;
static constexpr uint32_t TextOffset = 0x200;
static constexpr uint32_t TextSize = 0x100;

// Layout of the headers of the generated XEX files
static constexpr uint32_t HeaderSize = 0x400;
static constexpr uint32_t FormatInfoOffset = 0x80;
static constexpr uint32_t ImportsOffset = 0xC0;
static constexpr uint32_t DeltaPatchOffset = 0x100;
static constexpr uint32_t SecurityOffset = 0x200;

static void Write16(Bytes& bytes, size_t offset, uint16_t value)
{
    bytes[offset] = uint8_t(value >> 8);
    bytes[offset + 1] = uint8_t(value);
}

static void Write32(Bytes& bytes, size_t offset, uint32_t value)
{
    Write16(bytes, offset, uint16_t(value >> 16));
    Write16(bytes, offset + 2, uint16_t(value));
}

static void WriteLittle32(Bytes& bytes, size_t offset, uint32_t value)
{
    Write32(bytes, offset, ByteSwap(value));
}

static void Append(Bytes& bytes, const Bytes& other)
{
    bytes.insert(bytes.end(), other.begin(), other.end());
}

// PE image with a single code section
static Bytes MakePE()
{
    constexpr size_t NtHeaders = 0x40;
    constexpr size_t SectionHeader = NtHeaders + 0xF8;

    Bytes image(ImageSize);
    WriteLittle32(image, 0x3C, NtHeaders);
    image[NtHeaders + 6] = 1; // NumberOfSections
    memcpy(&image[SectionHeader], ".textabc", 8);
    WriteLittle32(image, SectionHeader + 8, TextSize);
    WriteLittle32(image, SectionHeader + 12, TextOffset);
    WriteLittle32(image, SectionHeader + 36, 0x20); // IMAGE_SCN_CNT_CODE

    for (size_t i = 0; i < TextSize; i++)
    {
        image[TextOffset + i] = uint8_t(i + 1);
    }

    return image;
}

static void AddOptHeader(Bytes& xex, uint32_t key, uint32_t value)
{
    const uint32_t count = ByteSwap(*(const uint32_t*)&xex[20]);
    Write32(xex, 24 + count * 8, key);
    Write32(xex, 28 + count * 8, value);
    Write32(xex, 20, count + 1);
}

// The information following the compression type and the data after the header depend on the type.
static Bytes MakeXex(uint16_t compressionType, const Bytes& formatInfo, const Bytes& data, uint32_t headerSize = HeaderSize)
{
    Bytes xex(headerSize);
    memcpy(xex.data(), "XEX2", 4);
    Write32(xex, 8, headerSize);
    Write32(xex, 16, SecurityOffset);
    AddOptHeader(xex, XEX_HEADER_FILE_FORMAT_INFO, FormatInfoOffset);
    AddOptHeader(xex, XEX_HEADER_IMAGE_BASE_ADDRESS, ImageBase);

    Write32(xex, FormatInfoOffset, uint32_t(8 + formatInfo.size()));
    Write16(xex, FormatInfoOffset + 6, compressionType);
    std::copy(formatInfo.begin(), formatInfo.end(), xex.begin() + FormatInfoOffset + 8);

    Write32(xex, SecurityOffset + offsetof(Xex2SecurityInfo, imageSize), ImageSize);
    Append(xex, data);
    return xex;
}

static Image Parse(const Bytes& bytes)
{
    return Image::ParseImage(bytes.data(), bytes.size());
}

static bool IsExpectedImage(const Image& image)
{
    const auto* section = image.Find(".textabc");
    return image.data != nullptr && image.base == ImageBase && section != nullptr &&
        section->base == ImageBase + TextOffset && section->size == TextSize && (section->flags & SectionFlags_Code) != 0 &&
        memcmp(image.data.get(), MakePE().data(), ImageSize) == 0;
}

// None of the prefixes contain the entire file.
static void CheckTruncated(const Bytes& bytes)
{
    for (size_t size = 4; size < bytes.size(); size += 4)
    {
        CHECK(Parse(Bytes(bytes.begin(), bytes.begin() + size)).data == nullptr);
    }
}

static Bytes MakeElf()
{
    constexpr size_t ProgramHeader = 0x34;
    constexpr size_t SectionHeader = 0x54;

    Bytes elf(0x100);
    memcpy(elf.data(), "\x7F" "ELF\x01\x02\x01", 7);
    Write32(elf, 28, ProgramHeader);
    Write32(elf, 32, SectionHeader);
    Write16(elf, 44, 1); // e_phnum
    Write16(elf, 48, 3); // e_shnum
    Write16(elf, 50, 2); // e_shstrndx

    Write32(elf, ProgramHeader, 1); // PT_LOAD
    Write32(elf, ProgramHeader + 8, ImageBase);

    const size_t text = SectionHeader + 40;
    Write32(elf, text, 1); // sh_name
    Write32(elf, text + 4, 1); // SHT_PROGBITS
    Write32(elf, text + 8, 4); // SHF_EXECINSTR
    Write32(elf, text + 12, ImageBase + 0x1000);
    Write32(elf, text + 16, 0xD8);
    Write32(elf, text + 20, 0x28);

    const size_t strings = text + 40;
    Write32(elf, strings, 6); // sh_name, empty string
    Write32(elf, strings + 4, 3); // SHT_STRTAB
    Write32(elf, strings + 16, 0xCC);
    Write32(elf, strings + 20, 8);
    memcpy(&elf[0xCC], "\0.text", 7);
    return elf;
}

TEST(ElfValid)
{
    const auto image = Parse(MakeElf());
    const auto* section = image.Find(".text");
    CHECK(image.base == ImageBase);
    CHECK(section != nullptr && section->base == ImageBase + 0x1000 && section->size == 0x28 && section->flags == SectionFlags_Code);
}

TEST(ElfUnnamedSection)
{
    auto elf = MakeElf();
    Write32(elf, 0x54 + 80, 0); // sh_name of the string table
    CHECK(Parse(elf).Find(".text") != nullptr);
}

TEST(ElfMalformed)
{
    CheckTruncated(MakeElf());

    auto elf = MakeElf();
    Write32(elf, 32, 0xFFFFFF00); // e_shoff
    CHECK(Parse(elf).data == nullptr);

    elf = MakeElf();
    Write16(elf, 44, 0xFFFF); // e_phnum
    CHECK(Parse(elf).data == nullptr);
}

TEST(ImageFindAddress)
{
    const auto image = Parse(MakeElf());
    const auto* begin = (const uint8_t*)image.Find(ImageBase + 0x1000);
    CHECK(begin == image.data.get() + 0xD8);
    CHECK(image.Find(ImageBase + 0x1027) == begin + 0x27);
    CHECK(image.Find(ImageBase + 0x1028) == nullptr);
    CHECK(image.Find(ImageBase + 0x0FFF) == nullptr);
    CHECK(Image().Find(ImageBase) == nullptr);
}

TEST(XexUncompressed)
{
    CHECK(IsExpectedImage(Parse(MakeXex(XEX_COMPRESSION_NONE, {}, MakePE()))));
}

TEST(XexTruncated)
{
    CheckTruncated(MakeXex(XEX_COMPRESSION_NONE, {}, MakePE()));
}

TEST(XexHeaderOutOfBounds)
{
    const auto xex = MakeXex(XEX_COMPRESSION_NONE, {}, MakePE());
    for (const size_t offset : { 8, 16, 20 }) // headerSize, securityOffset, headerCount
    {
        auto malformed = xex;
        Write32(malformed, offset, 0xFFFFFFF0);
        CHECK(Parse(malformed).data == nullptr);
    }

    auto malformed = xex;
    Write32(malformed, 28, 0xFFFFFFF0); // offset of the file format info
    CHECK(Parse(malformed).data == nullptr);

    malformed = xex;
    Write32(malformed, 24, XEX_HEADER_ENTRY_POINT); // no file format info
    CHECK(Parse(malformed).data == nullptr);

    malformed = xex;
    Write32(malformed, HeaderSize + 0x3C, 0xFFFFFFFF); // e_lfanew
    CHECK(Parse(malformed).data == nullptr);
}

TEST(XexSectionOutOfBounds)
{
    // The section is cut off at the end of the image.
    auto xex = MakeXex(XEX_COMPRESSION_NONE, {}, MakePE());
    WriteLittle32(xex, HeaderSize + 0x138 + 8, 0x10000);

    const auto image = Parse(xex);
    const auto* section = image.Find(".textabc");
    CHECK(section != nullptr && section->size == ImageSize - TextOffset);
}

static Bytes MakeImportXex()
{
    // One library with one function
    Bytes imports(12 + 12 + 40 + 4);
    Write32(imports, 4, 12); // sizeOfStringTable
    Write32(imports, 8, 1); // numImports
    memcpy(&imports[12], "xam.xex", 8);
    Write16(imports, 24 + 38, 1); // numberOfImports
    Write32(imports, 64, ImageBase + TextOffset);

    auto xex = MakeXex(XEX_COMPRESSION_NONE, {}, MakePE());
    memcpy(&xex[ImportsOffset], imports.data(), imports.size());
    AddOptHeader(xex, XEX_HEADER_IMPORT_LIBRARIES, ImportsOffset);
    Write32(xex, HeaderSize + TextOffset, 0x01000001);
    return xex;
}

TEST(XexImports)
{
    const auto image = Parse(MakeImportXex());
    CHECK(image.data != nullptr);
    CHECK(image.data != nullptr && memcmp(image.data.get() + TextOffset, "\x60\0\0\0\x60\0\0\0\x60\0\0\0\x4E\x80\0\x20", 16) == 0);
}

TEST(XexImportsMalformed)
{
    const auto xex = MakeImportXex();
    for (const uint32_t thunk : { 0u, ImageBase - 4, ImageBase + ImageSize, 0xFFFFFFFFu })
    {
        auto malformed = xex;
        Write32(malformed, ImportsOffset + 64, thunk);
        CHECK(Parse(malformed).data == nullptr);
    }

    auto malformed = xex;
    Write32(malformed, ImportsOffset + 4, 0xFFFFFFF0); // sizeOfStringTable
    CHECK(Parse(malformed).data == nullptr);

    malformed = xex;
    Write32(malformed, ImportsOffset + 8, 0xFFFFFFF0); // numImports
    CHECK(Parse(malformed).data == nullptr);

    malformed = xex;
    Write16(malformed, ImportsOffset + 24 + 38, 0xFFFF); // numberOfImports
    CHECK(Parse(malformed).data == nullptr);
}

static Bytes MakeBasicXex()
{
    // Everything after the code is zero.
    constexpr uint32_t DataSize = TextOffset + TextSize;
    Bytes blocks(8);
    Write32(blocks, 0, DataSize);
    Write32(blocks, 4, ImageSize - DataSize);

    auto data = MakePE();
    data.resize(DataSize);
    return MakeXex(XEX_COMPRESSION_BASIC, blocks, data);
}

TEST(XexBasicCompression)
{
    CHECK(IsExpectedImage(Parse(MakeBasicXex())));
}

TEST(XexBasicCompressionMalformed)
{
    const auto xex = MakeBasicXex();
    CheckTruncated(xex);

    auto malformed = xex;
    Write32(malformed, FormatInfoOffset + 8, 0xFFFFFFF0); // dataSize
    CHECK(Parse(malformed).data == nullptr);

    malformed = xex;
    Write32(malformed, FormatInfoOffset, 0); // infoSize
    CHECK(Parse(malformed).data == nullptr);
}

// LZX stream with a single uncompressed block
static Bytes MakeLzx(const Bytes& data)
{
    Bytes lzx(16);
    const uint32_t header = (3u << 28) | uint32_t(data.size() << 4);
    lzx[0] = uint8_t(header >> 16);
    lzx[1] = uint8_t(header >> 24);
    lzx[2] = uint8_t(header);
    lzx[3] = uint8_t(header >> 8);
    lzx[4] = lzx[8] = lzx[12] = 1; // repeated offsets
    Append(lzx, data);
    return lzx;
}

static void HashBlock(const uint8_t* block, size_t size, uint8_t* digest)
{
    sha1::SHA1 sha1;
    sha1.processBytes(block, size);
    sha1.finalize(*(uint8_t(*)[0x14])digest);
}

// Window size and the first block, followed by nothing
static Bytes MakeNormalFormatInfo(const Bytes& block)
{
    Bytes info(28);
    Write32(info, 0, 0x8000);
    Write32(info, 4, uint32_t(block.size()));
    HashBlock(block.data(), block.size(), &info[8]);
    return info;
}

static Bytes MakeNormalBlock()
{
    const auto lzx = MakeLzx(MakePE());
    Bytes block(26); // information of the next block, size of the first chunk
    Write16(block, 24, uint16_t(lzx.size()));
    Append(block, lzx);
    block.resize(block.size() + 2);
    return block;
}

TEST(XexNormalCompression)
{
    const auto block = MakeNormalBlock();
    CHECK(IsExpectedImage(Parse(MakeXex(XEX_COMPRESSION_NORMAL, MakeNormalFormatInfo(block), block))));
}

TEST(XexNormalCompressionMalformed)
{
    const auto block = MakeNormalBlock();
    const auto xex = MakeXex(XEX_COMPRESSION_NORMAL, MakeNormalFormatInfo(block), block);
    CheckTruncated(xex);

    // The chunk is larger than the block.
    auto malformedBlock = block;
    Write16(malformedBlock, 24, 0xFFFF);
    CHECK(Parse(MakeXex(XEX_COMPRESSION_NORMAL, MakeNormalFormatInfo(malformedBlock), malformedBlock)).data == nullptr);

    // The block is too small to have the information of the next one.
    malformedBlock.resize(4);
    CHECK(Parse(MakeXex(XEX_COMPRESSION_NORMAL, MakeNormalFormatInfo(malformedBlock), malformedBlock)).data == nullptr);

    auto malformed = xex;
    Write32(malformed, FormatInfoOffset + 8, 0); // windowSize
    CHECK(Parse(malformed).data == nullptr);
}

static void AppendDelta(Bytes& bytes, uint32_t oldAddress, uint32_t newAddress, uint16_t uncompressedLength, uint16_t compressedLength)
{
    Bytes delta(12);
    Write32(delta, 0, oldAddress);
    Write32(delta, 4, newAddress);
    Write16(delta, 8, uncompressedLength);
    Write16(delta, 10, compressedLength);
    Append(bytes, delta);
}

static constexpr uint32_t LargeHeaderSize = 0x800;
static constexpr uint32_t NewHeaderSizeOffset = 0x3F0;

// The patch changes the size of the header from LargeHeaderSize to HeaderSize.
static Bytes MakePatchBase(uint16_t compressionType = XEX_COMPRESSION_NONE)
{
    const bool compressed = compressionType == XEX_COMPRESSION_NORMAL;
    const auto data = compressed ? MakeNormalBlock() : MakePE();
    auto xex = MakeXex(compressionType, compressed ? MakeNormalFormatInfo(data) : Bytes(), data, LargeHeaderSize);
    Write32(xex, NewHeaderSizeOffset, HeaderSize);
    return xex;
}

static Bytes MakePatch(const Bytes& imageDeltas)
{
    Bytes block(24);
    Append(block, imageDeltas);

    auto patch = MakeXex(XEX_COMPRESSION_DELTA, MakeNormalFormatInfo(block), block);
    Write32(patch, 4, XEX_MODULE_MODULE_PATCH | XEX_MODULE_PATCH_DELTA);
    AddOptHeader(patch, XEX_HEADER_DELTA_PATCH_DESCRIPTOR, DeltaPatchOffset);

    Bytes headerDeltas;
    AppendDelta(headerDeltas, NewHeaderSizeOffset, offsetof(Xex2Header, headerSize), 4, 1);
    AppendDelta(headerDeltas, 0, 0, 0, 0);

    constexpr size_t InfoOffset = DeltaPatchOffset + offsetof(Xex2OptDeltaPatchDescriptor, info);
    Write32(patch, DeltaPatchOffset, uint32_t(headerDeltas.size()));
    Write32(patch, DeltaPatchOffset + offsetof(Xex2OptDeltaPatchDescriptor, sizeOfTargetHeaders), HeaderSize);
    memcpy(&patch[InfoOffset], headerDeltas.data(), headerDeltas.size());

    // The key of the original file, encrypted with the key of the new one. Both of them have the same.
    uint8_t key[16]{};
    AES_ctx context;
    AES_init_ctx_iv(&context, Xex2RetailKey, AESBlankIV);
    AES_CBC_decrypt_buffer(&context, key, sizeof(key));

    uint8_t* keySource = &patch[DeltaPatchOffset + offsetof(Xex2OptDeltaPatchDescriptor, imageKeySource)];
    memcpy(keySource, key, sizeof(key));
    AES_init_ctx_iv(&context, key, AESBlankIV);
    AES_CBC_encrypt_buffer(&context, keySource, sizeof(key));
    return patch;
}

static XexPatcher::Result ApplyPatch(const Bytes& xex, const Bytes& patch, Bytes& result)
{
    return XexPatcher::apply(xex.data(), xex.size(), patch.data(), patch.size(), result, false);
}

TEST(PatchWithSmallerHeader)
{
    Bytes deltas;
    AppendDelta(deltas, TextOffset, TextOffset + 0x80, 0x10, 1); // move
    AppendDelta(deltas, 0, TextOffset + 0x90, 0x10, 0); // zero

    const auto lzx = MakeLzx({ 'P', 'A', 'T', 'C', 'H', 'E', 'D', '!' });
    AppendDelta(deltas, TextOffset, TextOffset + 0xA0, 8, uint16_t(lzx.size()));
    Append(deltas, lzx);

    auto expected = MakePE();
    memcpy(&expected[TextOffset + 0x80], &expected[TextOffset], 0x10);
    memset(&expected[TextOffset + 0x90], 0, 0x10);
    memcpy(&expected[TextOffset + 0xA0], "PATCHED!", 8);

    for (const uint16_t compressionType : { XEX_COMPRESSION_NONE, XEX_COMPRESSION_NORMAL })
    {
        Bytes result;
        CHECK(ApplyPatch(MakePatchBase(compressionType), MakePatch(deltas), result) == XexPatcher::Result::Success);

        const auto image = Parse(result);
        CHECK(image.data != nullptr && memcmp(image.data.get(), expected.data(), ImageSize) == 0);
    }
}

TEST(PatchOutOfBounds)
{
    struct { uint32_t oldAddress; uint32_t newAddress; uint16_t uncompressedLength; uint16_t compressedLength; } const deltas[] =
    {
        { 0, 0x7FFFFFFF, 0x10, 0 },
        { 0, 0x7FFFFFFF, 0x10, 1 },
        { 0x7FFFFFFF, 0, 0x10, 1 },
        { 0, 0, 0x10, 0xFFFF },
    };

    for (const auto& delta : deltas)
    {
        Bytes bytes;
        AppendDelta(bytes, delta.oldAddress, delta.newAddress, delta.uncompressedLength, delta.compressedLength);

        Bytes result;
        CHECK(ApplyPatch(MakePatchBase(), MakePatch(bytes), result) == XexPatcher::Result::PatchFailed);
    }
}

TEST(PatchTruncated)
{
    const auto xex = MakePatchBase();
    Bytes deltas;
    AppendDelta(deltas, TextOffset, TextOffset + 0x80, 0x10, 1);
    const auto patch = MakePatch(deltas);

    Bytes result;
    for (size_t size = 4; size < patch.size(); size += 4)
    {
        CHECK(ApplyPatch(xex, Bytes(patch.begin(), patch.begin() + size), result) != XexPatcher::Result::Success);
    }

    for (size_t size = 4; size < LargeHeaderSize; size += 4)
    {
        CHECK(ApplyPatch(Bytes(xex.begin(), xex.begin() + size), patch, result) != XexPatcher::Result::Success);
    }
}
