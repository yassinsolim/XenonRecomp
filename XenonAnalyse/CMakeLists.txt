# cmake_minimum_required (VERSION 3.16)

project("XenonAnalyse")

add_library(LibXenonAnalyse
    "function.cpp"
    "switch_table.cpp")
target_include_directories(LibXenonAnalyse PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(LibXenonAnalyse PUBLIC XenonUtils)

add_executable(XenonAnalyse 
    "main.cpp")

target_link_libraries(XenonAnalyse PRIVATE LibXenonAnalyse fmt::fmt)
