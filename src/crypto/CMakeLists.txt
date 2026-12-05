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

# Vendored mldsa-native (src/mldsa), portable C only. ML-DSA-44 and ML-DSA-87
# are compiled from the monolithic source as two multi-level objects; the
# shared (parameter-set independent) code goes into the first one only.
enable_language(C)
set(MLDSA_NATIVE_SOURCE ${PROJECT_SOURCE_DIR}/src/mldsa/mldsa/mldsa_native.c)
foreach(level 44 87)
  add_library(mldsa_native_${level} OBJECT EXCLUDE_FROM_ALL ${MLDSA_NATIVE_SOURCE})
  if(level EQUAL 44)
    set(mldsa_shared MLD_CONFIG_MULTILEVEL_WITH_SHARED)
  else()
    set(mldsa_shared MLD_CONFIG_MULTILEVEL_NO_SHARED)
  endif()
  target_compile_definitions(mldsa_native_${level} PRIVATE
    MLD_CONFIG_PARAMETER_SET=${level}
    ${mldsa_shared}
    "MLD_CONFIG_FILE=\"${CMAKE_CURRENT_SOURCE_DIR}/mldsa_config.h\""
  )
  set_target_properties(mldsa_native_${level} PROPERTIES
    C_STANDARD 99
    POSITION_INDEPENDENT_CODE ON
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
