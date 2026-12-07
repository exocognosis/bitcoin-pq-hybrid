# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

add_library(bitcoin_crypto STATIC EXCLUDE_FROM_ALL
  $<$<NOT:$<STREQUAL:${CMAKE_SYSTEM_NAME},Generic>>:aes.cpp>
  chacha20.cpp
  chacha20poly1305.cpp
  hex_base.cpp
  hkdf_sha256_32.cpp
  hmac_sha256.cpp
  hmac_sha512.cpp
  mldsa.cpp
  muhash.cpp
  poly1305.cpp
  ripemd160.cpp
  sha1.cpp
  sha256.cpp
  sha256_sse4.cpp
  sha3.cpp
  sha512.cpp
  siphash.cpp
  ../support/cleanse.cpp
  $<$<NOT:$<STREQUAL:${CMAKE_SYSTEM_NAME},Generic>>:../support/lockedpool.cpp>
)

target_link_libraries(bitcoin_crypto
  PRIVATE
    core_interface
)

# Vendored mldsa-native (src/mldsa). ML-DSA-44 and ML-DSA-87 are compiled from
# the monolithic source as two multi-level objects; the shared (parameter-set
# independent) code, including the assembly backends, goes into the first one.
enable_language(C)
# Like the top-level CXX rule: APPEND_{CPP,C}FLAGS must come last so they can
# override build-system flags (e.g. the sanitizer CI's -U_FORTIFY_SOURCE, which
# MSan needs because it does not intercept glibc's __memcpy_chk).
string(APPEND CMAKE_C_COMPILE_OBJECT " ${APPEND_CPPFLAGS} ${APPEND_CFLAGS}")

# Optional native backends: AArch64 (NEON) and x86-64 (AVX2, run-time
# dispatched). Assembly is GNU-syntax .S, so MSVC and multi-arch (universal)
# macOS builds fall back to portable C.
set(mldsa_native_arch "")
if(CMAKE_OSX_ARCHITECTURES)
  list(LENGTH CMAKE_OSX_ARCHITECTURES mldsa_osx_arch_count)
  if(mldsa_osx_arch_count EQUAL 1)
    set(mldsa_target_processor ${CMAKE_OSX_ARCHITECTURES})
  else()
    set(mldsa_target_processor "")
  endif()
else()
  set(mldsa_target_processor ${CMAKE_SYSTEM_PROCESSOR})
endif()
if(NOT MSVC)
  if(mldsa_target_processor MATCHES "^(aarch64|arm64|ARM64)$")
    set(mldsa_native_arch aarch64)
  elseif(mldsa_target_processor MATCHES "^(x86_64|amd64|AMD64)$")
    include(CheckCSourceCompiles)
    check_c_source_compiles("
      #include <cpuid.h>
      int main(void) {
        unsigned int a, b, c, d;
        __cpuid_count(7, 0, a, b, c, d);
        __asm__ volatile(\"vpxor %%ymm0, %%ymm1, %%ymm2\" ::: \"xmm0\", \"xmm1\", \"xmm2\");
        return (int)(a + b + c + d);
      }" MLDSA_HAVE_X86_64_AVX2_ASM)
    if(MLDSA_HAVE_X86_64_AVX2_ASM)
      set(mldsa_native_arch x86_64)
    endif()
  endif()
endif()
# Default OFF everywhere (opt-in, e.g. for benchmarking). ML-DSA verification
# is consensus-critical; until native and portable accept/reject results are
# compared by a differential fuzz target and CI covers x86-64 (with and without
# AVX2) and Linux AArch64, enabling it risks consensus divergence. Also note:
# - non-Apple AArch64: the backend's assembly carries no BTI landing pads or
#   GNU property note, so linking it would silently drop BTI
#   (-mbranch-protection=standard) for the whole executable;
# - Windows: the assembly path has not been tested with mingw-w64;
# - MemorySanitizer: assembly writes are not instrumented (false positives).
option(WITH_MLDSA_NATIVE_BACKEND "Use mldsa-native's AArch64 (NEON) / x86-64 (AVX2) assembly backends (opt-in; consensus-divergence risk, see doc/p2mr-hybrid-mldsa.md)." OFF)
if(WITH_MLDSA_NATIVE_BACKEND AND NOT mldsa_native_arch)
  message(FATAL_ERROR "WITH_MLDSA_NATIVE_BACKEND requested, but no mldsa-native backend is available for this target/toolchain.")
endif()
if(WITH_MLDSA_NATIVE_BACKEND)
  enable_language(ASM)
  string(APPEND CMAKE_ASM_COMPILE_OBJECT " ${APPEND_CPPFLAGS}")
  message(STATUS "mldsa-native backend: ${mldsa_native_arch}")
else()
  message(STATUS "mldsa-native backend: portable C")
endif()

# Bitcoin Core's hardening / sanitizer flags for the vendored C (and asm):
# core_interface's own compile options and definitions (-fstack-protector-all,
# -D_FORTIFY_SOURCE=3, -fstack-clash-protection, -fcf-protection=full,
# -mbranch-protection, ...) plus sanitize_interface and the per-config
# interfaces, but not warn_interface (C++-oriented warnings for our own code).
# NOTE: core_interface's options are copied when this file is processed
# (get_target_property, not a link), so anything added to core_interface
# after add_subdirectory(src) will not reach the mldsa objects.
add_library(mldsa_native_interface INTERFACE)
foreach(prop IN ITEMS INTERFACE_COMPILE_OPTIONS INTERFACE_COMPILE_DEFINITIONS)
  get_target_property(mldsa_core_${prop} core_interface ${prop})
  if(mldsa_core_${prop})
    set_property(TARGET mldsa_native_interface APPEND PROPERTY ${prop} ${mldsa_core_${prop}})
  endif()
endforeach()
target_link_libraries(mldsa_native_interface INTERFACE
  sanitize_interface
  $<$<CONFIG:RelWithDebInfo>:core_interface_relwithdebinfo>
  $<$<CONFIG:Debug>:core_interface_debug>
)

set(MLDSA_NATIVE_SOURCE ${PROJECT_SOURCE_DIR}/src/mldsa/mldsa/mldsa_native.c)
foreach(level 44 87)
  set(mldsa_sources ${MLDSA_NATIVE_SOURCE})
  if(level EQUAL 44)
    set(mldsa_shared MLD_CONFIG_MULTILEVEL_WITH_SHARED)
    if(WITH_MLDSA_NATIVE_BACKEND)
      # Level-independent: assembled once, into the WITH_SHARED object.
      list(APPEND mldsa_sources ${PROJECT_SOURCE_DIR}/src/mldsa/mldsa/mldsa_native_asm.S)
    endif()
  else()
    set(mldsa_shared MLD_CONFIG_MULTILEVEL_NO_SHARED)
  endif()
  add_library(mldsa_native_${level} OBJECT EXCLUDE_FROM_ALL ${mldsa_sources})
  target_compile_definitions(mldsa_native_${level} PRIVATE
    MLD_CONFIG_PARAMETER_SET=${level}
    ${mldsa_shared}
    "MLD_CONFIG_FILE=\"${CMAKE_CURRENT_SOURCE_DIR}/mldsa_config.h\""
    $<$<BOOL:${WITH_MLDSA_NATIVE_BACKEND}>:BITCOIN_MLDSA_NATIVE_BACKEND>
  )
  target_link_libraries(mldsa_native_${level} PRIVATE mldsa_native_interface)
  set_target_properties(mldsa_native_${level} PROPERTIES
    C_STANDARD 99
    POSITION_INDEPENDENT_CODE ON
    # Vendored code: never fail the build on its warnings.
    COMPILE_WARNING_AS_ERROR OFF
  )
  target_sources(bitcoin_crypto PRIVATE $<TARGET_OBJECTS:mldsa_native_${level}>)
endforeach()

if(HAVE_SSE41)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_SSE41)
  target_sources(bitcoin_crypto PRIVATE sha256_sse41.cpp)
  set_property(SOURCE sha256_sse41.cpp PROPERTY
    COMPILE_OPTIONS ${SSE41_CXXFLAGS}
  )
endif()

if(HAVE_AVX2)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_AVX2)
  target_sources(bitcoin_crypto PRIVATE sha256_avx2.cpp)
  set_property(SOURCE sha256_avx2.cpp PROPERTY
    COMPILE_OPTIONS ${AVX2_CXXFLAGS}
  )
endif()

if(HAVE_SSE41 AND HAVE_X86_SHANI)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_SSE41 ENABLE_X86_SHANI)
  target_sources(bitcoin_crypto PRIVATE sha256_x86_shani.cpp)
  set_property(SOURCE sha256_x86_shani.cpp PROPERTY
    COMPILE_OPTIONS ${SSE41_CXXFLAGS} ${X86_SHANI_CXXFLAGS}
  )
endif()

if(HAVE_ARM_SHANI)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_ARM_SHANI)
  target_sources(bitcoin_crypto PRIVATE sha256_arm_shani.cpp)
  set_property(SOURCE sha256_arm_shani.cpp PROPERTY
    COMPILE_OPTIONS ${ARM_SHANI_CXXFLAGS}
  )
endif()
