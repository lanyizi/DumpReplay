cmake_minimum_required(VERSION 3.21)
project(DumpReplay LANGUAGES CXX ASM_MASM)

if(NOT WIN32)
    message(FATAL_ERROR "DumpReplay only supports Windows.")
endif()

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(nlohmann_json CONFIG REQUIRED)
find_package(wil CONFIG REQUIRED)

# Check for x86 after compiler detection is complete
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR "DumpReplay is x86-only. Configure the project with Win32/x86.: ${CMAKE_SIZEOF_VOID_P}")
endif()

add_executable(dump_replay)
target_sources(dump_replay PRIVATE
    src/main.cpp
    src/snapshot.cpp
    src/surrogate.cpp
)
target_include_directories(dump_replay PRIVATE
    ${CMAKE_SOURCE_DIR}/src
)
target_compile_features(dump_replay PRIVATE cxx_std_20)
target_compile_definitions(dump_replay PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
)
target_compile_options(dump_replay PRIVATE
    $<$<CXX_COMPILER_ID:MSVC>:/utf-8>
)
target_link_libraries(dump_replay PRIVATE
    kernel32
    dbghelp
    nlohmann_json::nlohmann_json
    WIL::WIL
)

# Host tool — no special base or filler needed.
# Memory mapping happens into the surrogate, not the host.
if(MSVC)
    set_target_properties(dump_replay PROPERTIES LINK_FLAGS "/INCREMENTAL:NO /LARGEADDRESSAWARE")
endif()
set_target_properties(dump_replay PROPERTIES
    OUTPUT_NAME "DumpReplay"
)

# ---- Surrogate (minimal stub EXE) ----
add_executable(surrogate)
target_sources(surrogate PRIVATE src/surrogate_main.cpp src/filler.asm)
target_compile_features(surrogate PRIVATE cxx_std_20)
target_compile_definitions(surrogate PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(surrogate PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /GS->)
target_link_libraries(surrogate PRIVATE kernel32)
set_target_properties(surrogate PROPERTIES OUTPUT_NAME "Surrogate")
if(MSVC)
    set_target_properties(surrogate PROPERTIES LINK_FLAGS "/BASE:0x200000 /DYNAMICBASE:NO /SAFESEH:NO /INCREMENTAL:NO /LARGEADDRESSAWARE /NODEFAULTLIB /ENTRY:mainCRTStartup /SUBSYSTEM:CONSOLE")
endif()

# ---- Stub DLL (mock implementations) ----
add_library(stub_dll SHARED)
target_sources(stub_dll PRIVATE src/stub_dll.cpp)
target_compile_features(stub_dll PRIVATE cxx_std_20)
target_compile_definitions(stub_dll PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(stub_dll PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8>)
target_link_libraries(stub_dll PRIVATE kernel32)
set_target_properties(stub_dll PROPERTIES OUTPUT_NAME "StubDll")
if(MSVC)
    set_target_properties(stub_dll PROPERTIES LINK_FLAGS "/DYNAMICBASE /SAFESEH:NO")
endif()