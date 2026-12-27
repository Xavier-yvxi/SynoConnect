# CMakeLists.txt for BtProximityCP.dll and ipc_cp_selftest.exe
# Requires Windows 10/11 SDK (credentialprovider.h) and MSVC x64 toolchain.

cmake_minimum_required(VERSION 3.20)
project(BtProximityCP LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "BtProximityCP can only be built on Windows.")
endif()

add_library(BtProximityCP SHARED
    BtProximityCP.h
    BtProximityCP.cpp
    IpcClient.h
    IpcClient.cpp
    dllmain.cpp
    BtProximityCP.def
    BtProximityCP.rc
)

add_executable(ipc_cp_selftest
    ipc_cp_selftest.cpp
    IpcClient.h
    IpcClient.cpp
)
target_compile_features(ipc_cp_selftest PRIVATE cxx_std_17)
target_compile_definitions(ipc_cp_selftest PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN)
target_link_libraries(ipc_cp_selftest PRIVATE
    advapi32
    bcrypt
    crypt32
    ole32
    shell32
    uuid
)

target_compile_features(BtProximityCP PRIVATE cxx_std_17)
target_compile_options(BtProximityCP PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W4>)
target_compile_options(ipc_cp_selftest PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W4>)

target_compile_definitions(BtProximityCP PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
)

# Link standard Windows libraries needed by V2 Credential Provider + CNG/DPAPI/ACL/SID checks.
target_link_libraries(BtProximityCP PRIVATE
    advapi32
    ole32
    uuid
    secur32
    credui
    shell32
    shlwapi
    bcrypt
    crypt32
    gdi32
    user32
)

# Use static CRT (/MT in Release, /MTd in Debug) so BtProximityCP.dll has zero VC++ Redist
# runtime dependency inside LogonUI.exe.
set_property(TARGET BtProximityCP PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set_property(TARGET ipc_cp_selftest PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# Ensure static/clean deployment inside VM System32 if desired (optional).
set_target_properties(BtProximityCP PROPERTIES
    OUTPUT_NAME "BtProximityCP"
)
