cmake_minimum_required(VERSION 3.20)
project(HookSafetyStandalone LANGUAGES C CXX)

# Isolated HookSafety compile/test target. It does not add the main plugin
# project, does not generate or install a DLL, and does not require CommonLib/PCH.

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(HOOKSAFETY_REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")
set(ZYDIS_ROOT "${HOOKSAFETY_REPO_ROOT}/extern/zydis")
set(ZYCORE_ROOT "${HOOKSAFETY_REPO_ROOT}/extern/zycore")

set(ZYCORE_SOURCES
    "${ZYCORE_ROOT}/src/Allocator.c"
    "${ZYCORE_ROOT}/src/ArgParse.c"
    "${ZYCORE_ROOT}/src/Bitset.c"
    "${ZYCORE_ROOT}/src/Format.c"
    "${ZYCORE_ROOT}/src/List.c"
    "${ZYCORE_ROOT}/src/String.c"
    "${ZYCORE_ROOT}/src/Vector.c"
    "${ZYCORE_ROOT}/src/Zycore.c"
    "${ZYCORE_ROOT}/src/API/Memory.c"
    "${ZYCORE_ROOT}/src/API/Process.c"
    "${ZYCORE_ROOT}/src/API/Synchronization.c"
    "${ZYCORE_ROOT}/src/API/Terminal.c"
    "${ZYCORE_ROOT}/src/API/Thread.c")

set(ZYDIS_SOURCES
    "${ZYDIS_ROOT}/src/Decoder.c"
    "${ZYDIS_ROOT}/src/DecoderData.c"
    "${ZYDIS_ROOT}/src/Disassembler.c"
    "${ZYDIS_ROOT}/src/Encoder.c"
    "${ZYDIS_ROOT}/src/EncoderData.c"
    "${ZYDIS_ROOT}/src/Formatter.c"
    "${ZYDIS_ROOT}/src/FormatterATT.c"
    "${ZYDIS_ROOT}/src/FormatterBase.c"
    "${ZYDIS_ROOT}/src/FormatterBuffer.c"
    "${ZYDIS_ROOT}/src/FormatterIntel.c"
    "${ZYDIS_ROOT}/src/MetaInfo.c"
    "${ZYDIS_ROOT}/src/Mnemonic.c"
    "${ZYDIS_ROOT}/src/Register.c"
    "${ZYDIS_ROOT}/src/Segment.c"
    "${ZYDIS_ROOT}/src/SharedData.c"
    "${ZYDIS_ROOT}/src/String.c"
    "${ZYDIS_ROOT}/src/Utils.c"
    "${ZYDIS_ROOT}/src/Zydis.c")

add_library(Zycore STATIC ${ZYCORE_SOURCES})
target_include_directories(Zycore PUBLIC "${ZYCORE_ROOT}/include")
target_compile_definitions(Zycore PUBLIC ZYCORE_STATIC_BUILD)
if(MSVC)
    target_compile_options(Zycore PRIVATE /w)
else()
    target_compile_options(Zycore PRIVATE -w)
endif()

add_library(Zydis STATIC ${ZYDIS_SOURCES})
target_include_directories(Zydis PUBLIC "${ZYDIS_ROOT}/include")
target_include_directories(Zydis PRIVATE "${ZYDIS_ROOT}/src")
target_compile_definitions(Zydis PUBLIC ZYDIS_STATIC_BUILD)
target_link_libraries(Zydis PUBLIC Zycore)
if(MSVC)
    target_compile_options(Zydis PRIVATE /w)
else()
    target_compile_options(Zydis PRIVATE -w)
endif()

add_executable(hook_safety_cpp_tests
    "${HOOKSAFETY_REPO_ROOT}/src/HookSafety.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/hook_safety_cpp_tests.cpp")

target_compile_definitions(hook_safety_cpp_tests PRIVATE
    HOOKSAFETY_TESTING
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS)
target_include_directories(hook_safety_cpp_tests PRIVATE
    "${HOOKSAFETY_REPO_ROOT}/src"
    "${ZYDIS_ROOT}/include"
    "${ZYCORE_ROOT}/include")
target_link_libraries(hook_safety_cpp_tests PRIVATE Zydis Zycore)
if(WIN32)
    target_link_libraries(hook_safety_cpp_tests PRIVATE psapi)
endif()
if(MSVC)
    target_compile_options(hook_safety_cpp_tests PRIVATE /W4 /WX /permissive- /EHsc /fp:precise)
else()
    target_compile_options(hook_safety_cpp_tests PRIVATE -Wall -Wextra -Werror -fexceptions)
endif()

enable_testing()
add_test(NAME hook_safety_cpp_tests COMMAND hook_safety_cpp_tests)
