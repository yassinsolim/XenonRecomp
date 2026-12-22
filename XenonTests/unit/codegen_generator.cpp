#include "codegen_cases.h"
#include "recompiler.h"

struct CodegenCase
{
    const char* name;
    std::vector<uint32_t> code;
};

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        printf("Usage: XenonCodegenTestsGenerator [output file path]\n");
        return EXIT_FAILURE;
    }

    const CodegenCase cases[] =
    {
#define X(name, ...) { #name, { __VA_ARGS__ } },
        CODEGEN_CASES(X)
#undef X
    };

    Recompiler recompiler;
    recompiler.image.base = CodegenBase;
    recompiler.image.size = uint32_t(std::size(cases) * CodegenCaseStride);
    recompiler.image.data = std::make_unique<uint8_t[]>(recompiler.image.size);
    recompiler.image.Map(".text", 0, recompiler.image.size, SectionFlags_Code, recompiler.image.data.get());

#define CODEGEN_STRINGIFY(X) #X
#define CODEGEN_TO_STRING(X) CODEGEN_STRINGIFY(X)

    uint32_t base = CodegenBase;
    for (const auto& codegenCase : cases)
    {
        auto code = codegenCase.code;
        code.push_back(0x4E800020);

        const uint32_t size = uint32_t(code.size() * sizeof(uint32_t));
        if (size > CodegenCaseStride)
        {
            printf("%s is too long\n", codegenCase.name);
            return EXIT_FAILURE;
        }

        for (auto& word : code)
        {
            word = ByteSwap(word);
        }

        memcpy(recompiler.image.data.get() + (base - CodegenBase), code.data(), size);
        recompiler.image.symbols.emplace(codegenCase.name, base, size, Symbol_Function);
        recompiler.functions.emplace_back(base, size);

        if (strcmp(codegenCase.name, CODEGEN_TO_STRING(CODEGEN_SWITCH_CASE)) == 0)
        {
            recompiler.config.switchTables.emplace(base, RecompilerSwitchTable{ 11, { base + 0x14, base + 0x1C } });
        }

        base += CodegenCaseStride;
    }

    recompiler.println("#include \"codegen_context.h\"\n");
    for (const auto& codegenCase : cases)
    {
        recompiler.println("PPC_EXTERN_FUNC({});", codegenCase.name);
    }

    for (const auto& function : recompiler.functions)
    {
        if (!recompiler.Recompile(function))
        {
            return EXIT_FAILURE;
        }
    }

    std::ofstream stream(argv[1], std::ios::binary);
    stream.write(recompiler.out.data(), recompiler.out.size());
    stream.close();
    return stream ? EXIT_SUCCESS : EXIT_FAILURE;
}
