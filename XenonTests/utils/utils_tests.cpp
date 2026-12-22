#include <byteswap.h>
#include <disasm.h>
#include <file.h>
#include <memory_mapped_file.h>
#include <xbox.h>
#include <xdbf_wrapper.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

// The opcode table is only declared inside of the disassembler.
extern "C" const powerpc_opcode powerpc_opcodes[];
extern "C" const int powerpc_num_opcodes;

static int g_failureCount = 0;

#define CHECK(condition) \
    do \
    { \
        if (!(condition)) \
        { \
            printf("%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #condition); \
            ++g_failureCount; \
        } \
    } while (0)

// Deletes the file at the end of the test.
struct TemporaryFile
{
    std::filesystem::path path;

    TemporaryFile(const char* name, const std::string& contents) : path(std::filesystem::temp_directory_path() / name)
    {
        std::ofstream stream(path, std::ios::binary);
        stream.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    }

    ~TemporaryFile()
    {
        std::error_code error;
        std::filesystem::remove(path, error);
    }
};

// Byte swapping

enum TestFlags : uint32_t
{
    TestFlags_A = 0x1,
    TestFlags_B = 0x100
};

static void TestByteSwap()
{
    CHECK(ByteSwap<uint8_t>(0x12) == 0x12);
    CHECK(ByteSwap<uint16_t>(0x1234) == 0x3412);
    CHECK(ByteSwap<int16_t>(0x00FF) == int16_t(0xFF00));
    CHECK(ByteSwap<uint32_t>(0x12345678) == 0x78563412);
    CHECK(ByteSwap<uint64_t>(0x123456789ABCDEF0) == 0xF0DEBC9A78563412);

    // The bytes have to be swapped, not the value converted to an integer.
    const float swapped = ByteSwap(1.5f);
    const uint8_t expected[] = { 0x3F, 0xC0, 0x00, 0x00 };
    CHECK(memcmp(&swapped, expected, sizeof(expected)) == 0);
}

static void TestBigEndianValues()
{
    const uint8_t floatBytes[] = { 0x3F, 0xC0, 0x00, 0x00 };
    be<float> f = 1.5f;
    CHECK(memcmp(&f, floatBytes, sizeof(f)) == 0);
    CHECK(f.get() == 1.5f);

    const uint8_t doubleBytes[] = { 0xC0, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    be<double> d = -2.5;
    CHECK(memcmp(&d, doubleBytes, sizeof(d)) == 0);
    CHECK(d.get() == -2.5);

    const uint8_t enumBytes[] = { 0x00, 0x00, 0x01, 0x00 };
    be<TestFlags> e;
    CHECK(e.get() == TestFlags(0));
    e = TestFlags_B;
    CHECK(memcmp(&e, enumBytes, sizeof(e)) == 0);
    CHECK(e.get() == TestFlags_B);
}

static void TestBigEndianBitOperators()
{
    // Testing a flag must not change the value.
    be<uint32_t> flags = 0x12345678u;
    CHECK((flags & 0xFFu) == 0x78);
    CHECK(flags.get() == 0x12345678);
    CHECK((flags | 0x80000000u) == 0x92345678);
    CHECK(flags.get() == 0x12345678);

    flags |= 0x80000000u;
    CHECK(flags.get() == 0x92345678);
    flags &= 0xFFFFu;
    CHECK(flags.get() == 0x5678);

    be<uint16_t> halfword = uint16_t(0x00F0);
    halfword |= 0x0F00;
    halfword &= 0x0FF0;
    CHECK(halfword.get() == 0x0FF0);
}

// Files

static void TestLoadFile()
{
    const TemporaryFile file("xenon_utils_tests_load.bin", std::string("a\0b\r\n", 5));
    const auto data = LoadFile(file.path);
    CHECK(data.size() == 5);
    CHECK(data.size() == 5 && memcmp(data.data(), "a\0b\r\n", 5) == 0);

    const TemporaryFile empty("xenon_utils_tests_empty.bin", "");
    CHECK(LoadFile(empty.path).empty());
    CHECK(LoadFile(std::filesystem::temp_directory_path() / "xenon_utils_tests_missing.bin").empty());
    CHECK(LoadFile(std::filesystem::temp_directory_path()).empty());
}

static void CheckClosed(const MemoryMappedFile& file)
{
    CHECK(!file.isOpen());
    CHECK(file.data() == nullptr);
    CHECK(file.size() == 0);
}

static void TestMemoryMappedFile()
{
    const TemporaryFile first("xenon_utils_tests_map1.bin", "first");
    const TemporaryFile second("xenon_utils_tests_map2.bin", "second!");
    const auto missing = std::filesystem::temp_directory_path() / "xenon_utils_tests_missing.bin";

    MemoryMappedFile file;
    CheckClosed(file);

    CHECK(file.open(first.path));
    CHECK(file.size() == 5 && memcmp(file.data(), "first", 5) == 0);

    // Opening another file replaces the current one.
    CHECK(file.open(second.path));
    CHECK(file.size() == 7 && memcmp(file.data(), "second!", 7) == 0);

    MemoryMappedFile moved(std::move(file));
    CheckClosed(file);
    CHECK(moved.size() == 7 && memcmp(moved.data(), "second!", 7) == 0);

    moved.close();
    CheckClosed(moved);

    CHECK(moved.open(first.path));
    CHECK(!moved.open(missing));
    CheckClosed(moved);
}

static void TestMemoryMappedFileClosesOnce()
{
    const TemporaryFile mapped("xenon_utils_tests_map3.bin", "mapped");
    const TemporaryFile other("xenon_utils_tests_other.bin", "other");
    FILE* stream = nullptr;

    {
        MemoryMappedFile file(mapped.path);
        CHECK(file.isOpen());
        file.close();

        // This reuses the file descriptor on POSIX systems, the destructor must not close it.
        stream = fopen(other.path.string().c_str(), "rb");
        CHECK(stream != nullptr);
    }

    if (stream != nullptr)
    {
        char buffer[5]{};
        CHECK(fread(buffer, 1, sizeof(buffer), stream) == sizeof(buffer));
        CHECK(memcmp(buffer, "other", sizeof(buffer)) == 0);
        fclose(stream);
    }
}

// XDBF

struct BigEndianWriter
{
    std::vector<uint8_t> data;

    void Write(uint64_t value, size_t size)
    {
        for (size_t i = size; i > 0; i--)
            data.push_back(uint8_t(value >> ((i - 1) * 8)));
    }

    void Write(const std::string& value)
    {
        data.insert(data.end(), value.begin(), value.end());
    }
};

struct TestResource
{
    uint16_t ns;
    uint64_t id;
    std::vector<uint8_t> data;
};

static std::vector<uint8_t> MakeStrings(const std::vector<std::pair<uint16_t, std::string>>& strings)
{
    BigEndianWriter writer;
    writer.Write("XSTR");
    writer.Write(1, 4);
    writer.Write(0, 4);
    writer.Write(strings.size(), 2);
    for (const auto& [id, string] : strings)
    {
        writer.Write(id, 2);
        writer.Write(string.size(), 2);
        writer.Write(string);
    }
    return writer.data;
}

static std::vector<uint8_t> MakeAchievements(uint16_t count, uint16_t writtenCount)
{
    BigEndianWriter writer;
    writer.Write("XACH");
    writer.Write(1, 4);
    writer.Write(0, 4);
    writer.Write(count, 2);
    for (uint16_t i = 0; i < writtenCount; i++)
    {
        writer.Write(i + 1, 2); // AchievementID
        writer.Write(10, 2); // NameID
        writer.Write(11, 2); // UnlockedDescID
        writer.Write(12, 2); // LockedDescID
        writer.Write(7, 4); // ImageID
        writer.Write(5 * (i + 1), 2); // Gamerscore
        writer.Write(0, 2);
        writer.Write(0, 4); // Flags
        writer.Write(0, 8);
        writer.Write(0, 8);
    }
    return writer.data;
}

static std::vector<uint8_t> MakeXdbf(const std::vector<TestResource>& resources, uint32_t entryTableLength, uint32_t freeSpaceTableLength)
{
    BigEndianWriter writer;
    writer.Write("XDBF");
    writer.Write(0x10000, 4);
    writer.Write(entryTableLength, 4);
    writer.Write(resources.size(), 4);
    writer.Write(freeSpaceTableLength, 4);
    writer.Write(1, 4);

    size_t offset = 0;
    for (const auto& resource : resources)
    {
        writer.Write(resource.ns, 2);
        writer.Write(resource.id, 8);
        writer.Write(offset, 4);
        writer.Write(resource.data.size(), 4);
        offset += resource.data.size();
    }

    writer.data.resize(24 + entryTableLength * 18 + freeSpaceTableLength * 8);
    for (const auto& resource : resources)
        writer.data.insert(writer.data.end(), resource.data.begin(), resource.data.end());

    return writer.data;
}

static std::vector<TestResource> MakeResources()
{
    return
    {
        { XDBF_SPA_NAMESPACE_IMAGE, 7, { 1, 2, 3 } }, // An odd size, so the next ones are not aligned.
        { XDBF_SPA_NAMESPACE_STRING_TABLE, XDBF_LANGUAGE_ENGLISH, MakeStrings({ { 10, "Name" }, { 11, "Unlocked" }, { 12, "Locked!" } }) },
        { XDBF_SPA_NAMESPACE_METADATA, XACH_SIGNATURE, MakeAchievements(2, 2) }
    };
}

static void CheckXdbf(const std::vector<uint8_t>& data)
{
    const XDBFWrapper wrapper(data.data(), data.size());
    CHECK(wrapper.pBuffer == data.data());

    const auto image = wrapper.GetResource(XDBF_SPA_NAMESPACE_IMAGE, 7);
    CHECK(image && image.BufferSize == 3 && image.pBuffer[0] == 1 && image.pBuffer[2] == 3);
    CHECK(!wrapper.GetResource(XDBF_SPA_NAMESPACE_IMAGE, 8));

    CHECK(wrapper.GetString(XDBF_LANGUAGE_ENGLISH, 12) == "Locked!");
    CHECK(wrapper.GetString(XDBF_LANGUAGE_ENGLISH, 13).empty());
    CHECK(wrapper.GetString(XDBF_LANGUAGE_GERMAN, 12).empty());

    const auto achievements = wrapper.GetAchievements(XDBF_LANGUAGE_ENGLISH);
    CHECK(achievements.size() == 2);

    const auto achievement = wrapper.GetAchievement(XDBF_LANGUAGE_ENGLISH, 2);
    CHECK(achievement.ID == 2);
    CHECK(achievement.Name == "Name");
    CHECK(achievement.UnlockedDesc == "Unlocked");
    CHECK(achievement.LockedDesc == "Locked!");
    CHECK(achievement.Score == 10);
    CHECK(achievement.pImageBuffer == image.pBuffer && achievement.ImageBufferSize == 3);
    CHECK(wrapper.GetAchievement(XDBF_LANGUAGE_ENGLISH, 3).ID == 0);
}

static void TestXdbf()
{
    CheckXdbf(MakeXdbf(MakeResources(), 3, 1));
}

static void TestXdbfUnusedEntries()
{
    // The content is located after the whole entry table, including the entries that aren't in use.
    CheckXdbf(MakeXdbf(MakeResources(), 8, 4));
}

static void CheckInvalidXdbf(const XDBFWrapper& wrapper)
{
    CHECK(wrapper.pBuffer == nullptr);
    CHECK(!wrapper.GetResource(XDBF_SPA_NAMESPACE_IMAGE, 7));
    CHECK(wrapper.GetString(XDBF_LANGUAGE_ENGLISH, 10).empty());
    CHECK(wrapper.GetAchievements(XDBF_LANGUAGE_ENGLISH).empty());
    CHECK(wrapper.GetAchievement(XDBF_LANGUAGE_ENGLISH, 1).ID == 0);
}

static void TestInvalidXdbf()
{
    CheckInvalidXdbf(XDBFWrapper());
    CheckInvalidXdbf(XDBFWrapper(nullptr, 100));

    auto data = MakeXdbf(MakeResources(), 3, 1);
    CheckInvalidXdbf(XDBFWrapper(data.data(), 24));
    CheckInvalidXdbf(XDBFWrapper(data.data(), 24 + 3 * 18)); // Without the free space table

    auto badSignature = data;
    badSignature[0] = 'Y';
    CheckInvalidXdbf(XDBFWrapper(badSignature.data(), badSignature.size()));

    auto hugeTable = data;
    memset(hugeTable.data() + 8, 0xFF, 8); // EntryTableLength and EntryCount
    CheckInvalidXdbf(XDBFWrapper(hugeTable.data(), hugeTable.size()));

    auto tooManyEntries = data;
    tooManyEntries[15] = 4; // EntryCount
    CheckInvalidXdbf(XDBFWrapper(tooManyEntries.data(), tooManyEntries.size()));
}

static void TestTruncatedXdbf()
{
    // No size may cause an access outside of the buffer. The copies have the exact size, so ASan detects it.
    const auto data = MakeXdbf(MakeResources(), 3, 1);
    for (size_t size = 0; size < data.size(); size++)
    {
        const std::vector<uint8_t> truncated(data.begin(), data.begin() + size);
        const XDBFWrapper wrapper(truncated.data(), truncated.size());
        wrapper.GetString(XDBF_LANGUAGE_ENGLISH, 13);
        CHECK(wrapper.GetAchievements(XDBF_LANGUAGE_ENGLISH).empty());
    }

    // The counts and lengths inside of the resources can be too large as well.
    auto resources = MakeResources();
    resources[2].data = MakeAchievements(100, 2);
    auto counts = MakeXdbf(resources, 3, 1);
    CHECK(XDBFWrapper(counts.data(), counts.size()).GetAchievements(XDBF_LANGUAGE_ENGLISH).size() == 2);
    CHECK(XDBFWrapper(counts.data(), counts.size()).GetAchievement(XDBF_LANGUAGE_ENGLISH, 50).ID == 0);

    resources = { { XDBF_SPA_NAMESPACE_STRING_TABLE, XDBF_LANGUAGE_ENGLISH, MakeStrings({ { 10, "Name" } }) } };
    resources[0].data[16] = 0xFF; // The length of the string
    const auto strings = MakeXdbf(resources, 1, 1);
    CHECK(XDBFWrapper(strings.data(), strings.size()).GetString(XDBF_LANGUAGE_ENGLISH, 10).empty());
    CHECK(XDBFWrapper(strings.data(), strings.size()).GetString(XDBF_LANGUAGE_ENGLISH, 11).empty());
}

// Disassembler

static void TestOpcodeTableOrder()
{
    // The binary search needs the table to be sorted by the major opcode.
    for (int i = 1; i < powerpc_num_opcodes; i++)
        CHECK(PPC_OP(powerpc_opcodes[i - 1].opcode) <= PPC_OP(powerpc_opcodes[i].opcode));
}

static std::string Decode(uint32_t instruction)
{
    const uint8_t code[] = { uint8_t(instruction >> 24), uint8_t(instruction >> 16), uint8_t(instruction >> 8), uint8_t(instruction) };
    ppc_insn insn{};
    CHECK(ppc::Disassemble(code, 0x82000000, insn) == 4);
    return insn.opcode != nullptr ? std::string(insn.opcode->name) + " " + insn.op_str : "";
}

static void TestDecode()
{
    // From the first to the last major opcode, including the ones around the VMX128 instructions.
    CHECK(Decode(0x0C830000) == "tweqi r3,0");
    CHECK(Decode(0x10011C84) == "vor v0,v1,v3");
    CHECK(Decode(0x14200210) == "vand128 v1,v0,v0");
    CHECK(Decode(0x18200280) == "vmaxfp128 v1,v0,v0");
    CHECK(Decode(0x1C630003) == "mulli r3,r3,3");
    CHECK(Decode(0x4E800020) == "blr ");
    CHECK(Decode(0x7C0802A6) == "mflr r0");
    CHECK(Decode(0x80610054) == "lwz r3,84(r1)");
    CHECK(Decode(0xFC00102A) == "fadd f0,f0,f2");
    CHECK(Decode(0x00000000).empty());
    CHECK(Decode(0x04000000).empty());
}

static void TestDecodeArray()
{
    // Relative branches need the address of each instruction.
    const uint8_t code[] = { 0x48, 0x00, 0x00, 0x10, 0x48, 0x00, 0x00, 0x10, 0x60, 0x00, 0x00, 0x00 };
    ppc_insn insns[3]{};
    CHECK(ppc::Disassemble(code, 0x82000000, insns, 3) == 12);
    CHECK(strcmp(insns[0].op_str, "0x82000010") == 0);
    CHECK(strcmp(insns[1].op_str, "0x82000014") == 0);
    CHECK(insns[2].opcode != nullptr && strcmp(insns[2].opcode->name, "nop") == 0);
}

static void TestReadHalfwords()
{
    const bfd_byte bytes[] = { 0x12, 0x34 };
    CHECK(bfd_getb16(bytes) == 0x1234);
    CHECK(bfd_getl16(bytes) == 0x3412);
}

int main()
{
    TestByteSwap();
    TestBigEndianValues();
    TestBigEndianBitOperators();
    TestLoadFile();
    TestMemoryMappedFile();
    TestMemoryMappedFileClosesOnce();
    TestXdbf();
    TestXdbfUnusedEntries();
    TestInvalidXdbf();
    TestTruncatedXdbf();
    TestOpcodeTableOrder();
    TestDecode();
    TestDecodeArray();
    TestReadHalfwords();

    printf("%d checks failed\n", g_failureCount);
    return g_failureCount == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
