#include "recompiler_config.h"

static const toml::table& GetTable(const toml::node& node, const char* arrayName)
{
    if (auto table = node.as_table())
    {
        return *table;
    }

    throw std::runtime_error(fmt::format("{}: every entry has to be a table", arrayName));
}

template<typename T>
static T GetRequired(const toml::table& table, const char* key, const char* arrayName)
{
    if (auto value = table[key].value<T>())
    {
        return *std::move(value);
    }

    throw std::runtime_error(fmt::format("{}: \"{}\" is missing or invalid", arrayName, key));
}

static bool IsRegisterName(const std::string& name)
{
    if (name == "ctr" || name == "xer" || name == "reserved" || name == "fpscr")
    {
        return true;
    }

    const size_t prefixLength = name.compare(0, 2, "cr") == 0 ? 2 : 1;
    uint32_t count;
    if (prefixLength == 2)
        count = 8;
    else if (name[0] == 'r' || name[0] == 'f')
        count = 32;
    else if (name[0] == 'v')
        count = 128;
    else
        return false;

    uint32_t index;
    const char* end = name.data() + name.size();
    auto result = std::from_chars(name.data() + prefixLength, end, index);
    return result.ec == std::errc() && result.ptr == end && index < count;
}

void RecompilerConfig::Load(const std::string_view& configFilePath)
{
    directoryPath = configFilePath.substr(0, configFilePath.find_last_of("\\/") + 1);
    toml::table toml = toml::parse_file(configFilePath)
#if !TOML_EXCEPTIONS
        .table()
#endif
        ;

    if (auto mainPtr = toml["main"].as_table())
    {
        const auto& main = *mainPtr;
        filePath = main["file_path"].value_or<std::string>("");
        patchFilePath = main["patch_file_path"].value_or<std::string>("");
        patchedFilePath = main["patched_file_path"].value_or<std::string>("");
        outDirectoryPath = main["out_directory_path"].value_or<std::string>("");
        switchTableFilePath = main["switch_table_file_path"].value_or<std::string>("");

        skipLr = main["skip_lr"].value_or(false);
        skipMsr = main["skip_msr"].value_or(false);
        ctrAsLocalVariable = main["ctr_as_local"].value_or(false);
        xerAsLocalVariable = main["xer_as_local"].value_or(false);
        reservedRegisterAsLocalVariable = main["reserved_as_local"].value_or(false);
        crRegistersAsLocalVariables = main["cr_as_local"].value_or(false);
        nonArgumentRegistersAsLocalVariables = main["non_argument_as_local"].value_or(false);
        nonVolatileRegistersAsLocalVariables = main["non_volatile_as_local"].value_or(false);

        restGpr14Address = main["restgprlr_14_address"].value_or(0u);
        saveGpr14Address = main["savegprlr_14_address"].value_or(0u);
        restFpr14Address = main["restfpr_14_address"].value_or(0u);
        saveFpr14Address = main["savefpr_14_address"].value_or(0u);
        restVmx14Address = main["restvmx_14_address"].value_or(0u);
        saveVmx14Address = main["savevmx_14_address"].value_or(0u);
        restVmx64Address = main["restvmx_64_address"].value_or(0u);
        saveVmx64Address = main["savevmx_64_address"].value_or(0u);
        longJmpAddress = main["longjmp_address"].value_or(0u);
        setJmpAddress = main["setjmp_address"].value_or(0u);

        if (restGpr14Address == 0) fmt::println("ERROR: __restgprlr_14 address is unspecified");
        if (saveGpr14Address == 0) fmt::println("ERROR: __savegprlr_14 address is unspecified");
        if (restFpr14Address == 0) fmt::println("ERROR: __restfpr_14 address is unspecified");
        if (saveFpr14Address == 0) fmt::println("ERROR: __savefpr_14 address is unspecified");
        if (restVmx14Address == 0) fmt::println("ERROR: __restvmx_14 address is unspecified");
        if (saveVmx14Address == 0) fmt::println("ERROR: __savevmx_14 address is unspecified");
        if (restVmx64Address == 0) fmt::println("ERROR: __restvmx_64 address is unspecified");
        if (saveVmx64Address == 0) fmt::println("ERROR: __savevmx_64 address is unspecified");

        if (auto functionsArray = main["functions"].as_array())
        {
            for (auto& func : *functionsArray)
            {
                auto& funcTable = GetTable(func, "functions");
                uint32_t address = GetRequired<uint32_t>(funcTable, "address", "functions");
                uint32_t size = GetRequired<uint32_t>(funcTable, "size", "functions");
                functions.emplace(address, size);
            }
        }

        if (auto invalidArray = main["invalid_instructions"].as_array())
        {
            for (auto& instr : *invalidArray)
            {
                auto& instrTable = GetTable(instr, "invalid_instructions");
                uint32_t data = GetRequired<uint32_t>(instrTable, "data", "invalid_instructions");
                uint32_t size = GetRequired<uint32_t>(instrTable, "size", "invalid_instructions");
                if (size == 0)
                {
                    // The analysis would never get past the instruction.
                    throw std::runtime_error(fmt::format("invalid_instructions: size of 0x{:X} is zero", data));
                }

                invalidInstructions.emplace(data, size);
            }
        }

        if (!switchTableFilePath.empty())
        {
            toml::table switchToml = toml::parse_file(directoryPath + switchTableFilePath)
#if !TOML_EXCEPTIONS
                .table()
#endif
                ;
            if (auto switchArray = switchToml["switch"].as_array())
            {
                for (auto& entry : *switchArray)
                {
                    auto& table = GetTable(entry, "switch");
                    const uint32_t base = GetRequired<uint32_t>(table, "base", "switch");

                    RecompilerSwitchTable switchTable;
                    switchTable.r = GetRequired<uint32_t>(table, "r", "switch");
                    if (switchTable.r >= 32)
                    {
                        throw std::runtime_error(fmt::format("switch at 0x{:X}: r{} is not a valid register", base, switchTable.r));
                    }

                    auto labels = table["labels"].as_array();
                    if (labels == nullptr)
                    {
                        throw std::runtime_error(fmt::format("switch at 0x{:X}: \"labels\" is missing or not an array", base));
                    }

                    switchTable.labels.reserve(labels->size());
                    for (auto& label : *labels)
                    {
                        auto value = label.value<uint32_t>();
                        if (!value)
                        {
                            throw std::runtime_error(fmt::format("switch at 0x{:X}: \"labels\" has an invalid address", base));
                        }

                        switchTable.labels.push_back(*value);
                    }

                    switchTables.emplace(base, std::move(switchTable));
                }
            }
        }
    }

    if (auto midAsmHookArray = toml["midasm_hook"].as_array())
    {
        for (auto& entry : *midAsmHookArray)
        {
            auto& table = GetTable(entry, "midasm_hook");

            RecompilerMidAsmHook midAsmHook;
            midAsmHook.name = GetRequired<std::string>(table, "name", "midasm_hook");
            if (auto registerArray = table["registers"].as_array())
            {
                for (auto& reg : *registerArray)
                {
                    auto name = reg.value_or<std::string>("");
                    if (!IsRegisterName(name))
                    {
                        throw std::runtime_error(fmt::format("{}: \"{}\" is not a valid register", midAsmHook.name, name));
                    }

                    midAsmHook.registers.push_back(std::move(name));
                }
            }

            midAsmHook.ret = table["return"].value_or(false);
            midAsmHook.returnOnTrue = table["return_on_true"].value_or(false);
            midAsmHook.returnOnFalse = table["return_on_false"].value_or(false);

            midAsmHook.jumpAddress = table["jump_address"].value_or(0u);
            midAsmHook.jumpAddressOnTrue = table["jump_address_on_true"].value_or(0u);
            midAsmHook.jumpAddressOnFalse = table["jump_address_on_false"].value_or(0u);

            if ((midAsmHook.ret && midAsmHook.jumpAddress != NULL) ||
                (midAsmHook.returnOnTrue && midAsmHook.jumpAddressOnTrue != NULL) ||
                (midAsmHook.returnOnFalse && midAsmHook.jumpAddressOnFalse != NULL))
            {
                fmt::println("{}: can't return and jump at the same time", midAsmHook.name);
            }

            if ((midAsmHook.ret || midAsmHook.jumpAddress != NULL) &&
                (midAsmHook.returnOnFalse != NULL || midAsmHook.returnOnTrue != NULL ||
                    midAsmHook.jumpAddressOnFalse != NULL || midAsmHook.jumpAddressOnTrue != NULL))
            {
                fmt::println("{}: can't mix direct and conditional return/jump", midAsmHook.name);
            }

            midAsmHook.afterInstruction = table["after_instruction"].value_or(false);

            midAsmHooks.emplace(GetRequired<uint32_t>(table, "address", "midasm_hook"), std::move(midAsmHook));
        }
    }
}
