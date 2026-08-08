cmake_minimum_required(VERSION 3.16)
project(verusminer VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(FetchContent)
include(CheckCXXCompilerFlag)
find_package(Threads REQUIRED)
find_package(nlohmann_json CONFIG QUIET)

if(NOT nlohmann_json_FOUND)
    FetchContent_Declare(
        nlohmann_json
        URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
    )
    FetchContent_MakeAvailable(nlohmann_json)
endif()

get_target_property(VERUSMINER_NLOHMANN_JSON_INCLUDE_DIRS
    nlohmann_json::nlohmann_json
    INTERFACE_INCLUDE_DIRECTORIES
)

# Detect AVX2 / AVX512 support flags.
set(VERUSMINER_AVX2_FLAG "")
set(VERUSMINER_AVX512_FLAG "")

if(MSVC)
    check_cxx_compiler_flag("/arch:AVX2" VERUSMINER_HAS_AVX2)
    # MSVC has no dedicated AVX512 /arch flag in the same style as GCC/Clang.
    set(VERUSMINER_HAS_AVX512 FALSE)
    if(VERUSMINER_HAS_AVX2)
        set(VERUSMINER_AVX2_FLAG "/arch:AVX2")
    endif()
else()
    check_cxx_compiler_flag("-mavx2" VERUSMINER_HAS_AVX2)
    check_cxx_compiler_flag("-mavx512f" VERUSMINER_HAS_AVX512)
    if(VERUSMINER_HAS_AVX2)
        set(VERUSMINER_AVX2_FLAG "-mavx2")
    endif()
    if(VERUSMINER_HAS_AVX512)
        set(VERUSMINER_AVX512_FLAG "-mavx512f")
    endif()
endif()

add_library(verushash_scalar STATIC
    src/verushash/verus_hash.cpp
)
target_include_directories(verushash_scalar PUBLIC src)

add_library(verushash_avx2 STATIC
    src/verushash/avx2/verus_hash_avx2.cpp
)
target_include_directories(verushash_avx2 PUBLIC src)
if(VERUSMINER_HAS_AVX2 AND VERUSMINER_AVX2_FLAG)
    target_compile_options(verushash_avx2 PRIVATE ${VERUSMINER_AVX2_FLAG})
    target_compile_definitions(verushash_avx2 PRIVATE VERUSMINER_AVX2_ENABLED=1)
else()
    target_compile_definitions(verushash_avx2 PRIVATE VERUSMINER_AVX2_ENABLED=0)
endif()

add_library(verushash_avx512 STATIC
    src/verushash/avx512/verus_hash_avx512.cpp
)
target_include_directories(verushash_avx512 PUBLIC src)
if(VERUSMINER_HAS_AVX512 AND VERUSMINER_AVX512_FLAG)
    target_compile_options(verushash_avx512 PRIVATE ${VERUSMINER_AVX512_FLAG})
    target_compile_definitions(verushash_avx512 PRIVATE VERUSMINER_AVX512_ENABLED=1)
else()
    target_compile_definitions(verushash_avx512 PRIVATE VERUSMINER_AVX512_ENABLED=0)
endif()

add_executable(verusminer
    src/main.cpp
    src/miner.cpp
    src/stratum/stratum_client.cpp
    src/rpc/rpc_client.cpp
    src/util/hex.cpp
)

target_include_directories(verusminer PRIVATE src)
target_include_directories(verusminer PRIVATE ${VERUSMINER_NLOHMANN_JSON_INCLUDE_DIRS})

target_link_libraries(verusminer PRIVATE
    verushash_scalar
    verushash_avx2
    verushash_avx512
    nlohmann_json::nlohmann_json
    Threads::Threads
)
