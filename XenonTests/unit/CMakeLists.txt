project("XenonUnitTests")

# Analysis, loaders and configuration
add_executable(XenonUnitTests
    "main.cpp"
    "analyse_tests.cpp"
    "config_tests.cpp"
    "loader_tests.cpp"
    "${XENONRECOMP_ROOT}/recompiler_config.cpp")

# Recompiles the functions in codegen_cases.h
add_executable(XenonCodegenTestsGenerator
    "codegen_generator.cpp"
    "${XENONRECOMP_ROOT}/recompiler.cpp"
    "${XENONRECOMP_ROOT}/recompiler_config.cpp")

foreach(TARGET XenonUnitTests XenonCodegenTestsGenerator)
    target_include_directories(${TARGET} PRIVATE ${XENONRECOMP_ROOT})
    target_precompile_headers(${TARGET} PRIVATE "${XENONRECOMP_ROOT}/pch.h")
    target_compile_definitions(${TARGET} PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_link_libraries(${TARGET} PRIVATE
        LibXenonAnalyse
        XenonUtils
        fmt::fmt
        tomlplusplus::tomlplusplus
        xxHash::xxhash)

    if (CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        target_compile_options(${TARGET} PRIVATE -Wno-switch -Wno-unused-variable -Wno-null-arithmetic)
    endif()
endforeach()

target_include_directories(XenonUnitTests PRIVATE
    "${THIRDPARTY_ROOT}/tiny-AES-c"
    "${THIRDPARTY_ROOT}/TinySHA1")

# Executes the recompiled functions
set(CODEGEN_OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/codegen_functions.cpp")
add_custom_command(
    OUTPUT ${CODEGEN_OUTPUT}
    COMMAND XenonCodegenTestsGenerator ${CODEGEN_OUTPUT}
    DEPENDS XenonCodegenTestsGenerator)

add_executable(XenonCodegenTests
    "main.cpp"
    "codegen_tests.cpp"
    ${CODEGEN_OUTPUT})

target_include_directories(XenonCodegenTests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(XenonCodegenTests PRIVATE XenonUtils)

if (CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    target_compile_options(XenonCodegenTests PRIVATE -Wno-unused-label -Wno-unused-variable)
    if (CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
        target_compile_options(XenonCodegenTests PRIVATE "-march=sandybridge")
    endif()
endif()

add_test(NAME XenonUnitTests COMMAND XenonUnitTests)
add_test(NAME XenonCodegenTests COMMAND XenonCodegenTests)
