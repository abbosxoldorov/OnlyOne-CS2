cmake_minimum_required(VERSION 3.12)
project(OnlyOneExLoader)
set(CMAKE_CXX_STANDARD 20)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

option(OO_ENABLE_CRASH_DIAG "Enable VEH crash report diagnostics" OFF)
option(OO_GENERATE_MAP "Generate linker map file" OFF)
option(OO_STRICT_STEALTH_ONLY "Disable MinHook inline fallbacks" ON)

string(RANDOM LENGTH 8 ALPHABET "0123456789abcdef" BUILD_SEED)
add_definitions(-DBUILD_SEED=0x${BUILD_SEED} -DOO_EXLOADER_EDITION)
if(OO_ENABLE_CRASH_DIAG)
    add_definitions(-DOO_ENABLE_CRASH_DIAG)
endif()
if(OO_STRICT_STEALTH_ONLY)
    add_definitions(-DOO_STRICT_STEALTH_ONLY)
endif()

if(MSVC)
    set(CMAKE_CXX_FLAGS_RELEASE "/O2 /DNDEBUG /MT /utf-8 /EHsc /GR- /DWIN32_LEAN_AND_MEAN /D_CRT_SECURE_NO_WARNINGS /DNOMINMAX /DIMGUI_DISABLE_DEMO_WINDOWS /DIMGUI_DISABLE_DEBUG_TOOLS /DIMGUI_DISABLE_DEFAULT_SHELL_FUNCTIONS /DIMGUI_DISABLE_WIN32_DEFAULT_IME_FUNCTIONS /DIMGUI_IMPL_WIN32_DISABLE_GAMEPAD")
    set(CMAKE_C_FLAGS_RELEASE "/O2 /DNDEBUG /MT /DWIN32_LEAN_AND_MEAN")
else()
    set(CMAKE_CXX_FLAGS_RELEASE "-O2 -DNDEBUG -DWIN32_LEAN_AND_MEAN -DNOMINMAX -DIMGUI_DISABLE_DEMO_WINDOWS -DIMGUI_DISABLE_DEBUG_TOOLS -DIMGUI_DISABLE_DEFAULT_SHELL_FUNCTIONS -DIMGUI_IMPL_WIN32_DISABLE_GAMEPAD -ffile-prefix-map=${CMAKE_SOURCE_DIR}=. -fno-rtti -ffunction-sections -fdata-sections -fvisibility=hidden -fvisibility-inlines-hidden -fno-ident")
    set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG -DWIN32_LEAN_AND_MEAN -ffile-prefix-map=${CMAKE_SOURCE_DIR}=.")
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections -Wl,--exclude-all-symbols")
endif()

set(imgui_SOURCE_DIR "external/imgui")

enable_language(RC)
if(NOT MSVC)
    set(CMAKE_RC_COMPILER_INIT windres)
    set(CMAKE_RC_FLAGS "-I${CMAKE_CURRENT_SOURCE_DIR}/src")
endif()

set(ONLYONE_SOURCES
    src/main.cpp
    src/menu.cpp
    src/esp.cpp
    src/memory_obfuscator.cpp
    src/havsizlik/aegis_shield.cpp
    src/havsizlik/execution_hooking/private_hook.cpp
    src/onlyone.rc
    ${imgui_SOURCE_DIR}/imgui.cpp
    ${imgui_SOURCE_DIR}/imgui_draw.cpp
    ${imgui_SOURCE_DIR}/imgui_widgets.cpp
    ${imgui_SOURCE_DIR}/imgui_tables.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp
)

add_library(OnlyOne SHARED ${ONLYONE_SOURCES})
set_target_properties(OnlyOne PROPERTIES
    PREFIX ""
    OUTPUT_NAME "OnlyOne"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}"
)
if(NOT MSVC)
    target_compile_options(OnlyOne PRIVATE -flto=auto)
    target_link_options(OnlyOne PRIVATE -flto=auto)
    if(OO_GENERATE_MAP)
        target_link_options(OnlyOne PRIVATE "-Wl,-Map=${CMAKE_BINARY_DIR}/OnlyOne.map")
    endif()
endif()

target_include_directories(OnlyOne PRIVATE src ${imgui_SOURCE_DIR} ${imgui_SOURCE_DIR}/backends)
target_compile_definitions(OnlyOne PRIVATE IMGUI_USER_CONFIG="imgui_user_config.h")
target_link_libraries(OnlyOne PRIVATE d3d11 dxgi windowscodecs)
if(MSVC)
    target_link_libraries(OnlyOne PRIVATE delayimp)
    target_link_options(OnlyOne PRIVATE "/DELAYLOAD:d3dcompiler_47.dll")
endif()
