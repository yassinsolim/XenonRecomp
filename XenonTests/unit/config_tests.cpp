#include "test.h"
#include <recompiler_config.h>

static std::string WriteFile(const char* name, const std::string& text)
{
    const auto path = std::filesystem::temp_directory_path() / name;
    std::ofstream(path, std::ios::binary) << text;
    return path.generic_string();
}

// Returns false if the configuration was rejected.
static bool Load(RecompilerConfig& config, const std::string& text, const std::string& switchText = {})
{
    const auto switchPath = WriteFile("xenon_unit_tests_switch.toml", switchText);
    const auto path = WriteFile("xenon_unit_tests.toml", "[main]\nswitch_table_file_path = \"xenon_unit_tests_switch.toml\"\n" + text);

    bool loaded = true;
    try
    {
        config.Load(path);
    }
    catch (const std::exception&)
    {
        loaded = false;
    }

    std::filesystem::remove(path);
    std::filesystem::remove(switchPath);
    return loaded;
}

static bool Load(const std::string& text, const std::string& switchText = {})
{
    RecompilerConfig config;
    return Load(config, text, switchText);
}

TEST(ConfigValid)
{
    RecompilerConfig config;
    CHECK(Load(config,
        "functions = [{ address = 0x82000000, size = 0x10 }]\n"
        "invalid_instructions = [{ data = 0x12345678, size = 8 }]\n"
        "[[midasm_hook]]\n"
        "name = \"Hook\"\n"
        "address = 0x82000004\n"
        "registers = [\"r3\", \"f31\", \"v127\", \"cr6\", \"ctr\", \"xer\", \"reserved\", \"fpscr\"]\n",
        "[[switch]]\n"
        "base = 0x82000008\n"
        "r = 11\n"
        "labels = [0x8200000C, 0x82000010]\n"));

    CHECK(config.functions[0x82000000] == 0x10);
    CHECK(config.invalidInstructions[0x12345678] == 8);
    CHECK(config.midAsmHooks[0x82000004].name == "Hook");
    CHECK(config.midAsmHooks[0x82000004].registers.size() == 8);
    CHECK(config.switchTables[0x82000008].r == 11);
    CHECK((config.switchTables[0x82000008].labels == std::vector<uint32_t>{ 0x8200000C, 0x82000010 }));
}

TEST(ConfigInvalidFunctions)
{
    CHECK(!Load("functions = [{ address = 0x82000000 }]\n"));
    CHECK(!Load("functions = [{ address = \"0x82000000\", size = 4 }]\n"));
    CHECK(!Load("functions = [0x82000000]\n"));
}

TEST(ConfigInvalidInstructions)
{
    CHECK(!Load("invalid_instructions = [{ data = 0 }]\n"));
    CHECK(!Load("invalid_instructions = [{ data = 0, size = 0 }]\n"));
}

TEST(ConfigInvalidSwitchTables)
{
    CHECK(!Load("", "[[switch]]\nr = 11\nlabels = [0]\n"));
    CHECK(!Load("", "[[switch]]\nbase = 0\nr = 32\nlabels = [0]\n"));
    CHECK(!Load("", "[[switch]]\nbase = 0\nr = 11\n"));
    CHECK(!Load("", "[[switch]]\nbase = 0\nr = 11\nlabels = [-1]\n"));
}

TEST(ConfigInvalidMidAsmHooks)
{
    CHECK(!Load("[[midasm_hook]]\naddress = 0\n"));
    CHECK(!Load("[[midasm_hook]]\nname = \"Hook\"\n"));

    for (const char* name : { "", "r", "r32", "f32", "v128", "cr8", "cr", "r3x", "lr" })
    {
        CHECK(!Load(fmt::format("[[midasm_hook]]\nname = \"Hook\"\naddress = 0\nregisters = [\"{}\"]\n", name)));
    }
}
