# Standalone tests of the utilities, the submodules aren't needed:
#   cmake -S XenonTests/utils -B build-utils -G Ninja -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++
#   cmake --build build-utils
#   ctest --test-dir build-utils --output-on-failure
# Add -DXENON_UTILS_TESTS_SANITIZE=ON to use ASan and UBSan.
cmake_minimum_required (VERSION 3.20)

project("XenonUtilsTests" C CXX)

option(XENON_UTILS_TESTS_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

get_filename_component(REPOSITORY_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(XENONUTILS_ROOT "${REPOSITORY_ROOT}/XenonUtils")

if (XENON_UTILS_TESTS_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

add_subdirectory("${REPOSITORY_ROOT}/thirdparty/disasm" disasm)

add_executable(XenonUtilsTests
    "utils_tests.cpp"
    "${XENONUTILS_ROOT}/disasm.cpp"
    "${XENONUTILS_ROOT}/memory_mapped_file.cpp"
    "${XENONUTILS_ROOT}/xdbf_wrapper.cpp")

target_include_directories(XenonUtilsTests PRIVATE ${XENONUTILS_ROOT})
target_compile_definitions(XenonUtilsTests PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_link_libraries(XenonUtilsTests PRIVATE disasm)

enable_testing()
add_test(NAME XenonUtilsTests COMMAND XenonUtilsTests)
