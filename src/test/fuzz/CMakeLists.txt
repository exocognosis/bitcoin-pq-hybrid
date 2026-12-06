# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

add_subdirectory(util)

add_executable(fuzz
  addition_overflow.cpp
  addrman.cpp
  asmap.cpp
  asmap_direct.cpp
  autofile.cpp
  banman.cpp
  base_encode_decode.cpp
  bech32.cpp
  bip324.cpp
  bitdeque.cpp
  bitset.cpp
  block.cpp
  block_header.cpp
  block_index.cpp
  block_index_tree.cpp
  block_policy_estimator.cpp
  blockfilter.cpp
  bloom_filter.cpp
  buffered_file.cpp
  chain.cpp
  checkqueue.cpp
  cluster_linearize.cpp
  cmpctblock.cpp
  coins_view.cpp
  coinscache_sim.cpp
  connect_block.cpp
  connman.cpp
  crypto.cpp
  crypto_aes256.cpp
  crypto_aes256cbc.cpp
  crypto_chacha20.cpp
  crypto_chacha20poly1305.cpp
  crypto_common.cpp
  crypto_diff_fuzz_chacha20.cpp
  crypto_hkdf_hmac_sha256_l32.cpp
  crypto_poly1305.cpp
  cuckoocache.cpp
  dbwrapper.cpp
  decode_tx.cpp
  descriptor_parse.cpp
  deserialize.cpp
  difference_formatter.cpp
  eval_script.cpp
  feefrac.cpp
  fee_rate.cpp
  feeratediagram.cpp
  fees.cpp
  flatfile.cpp
  float.cpp
  golomb_rice.cpp
  headerssync.cpp
  hex.cpp
  http_request.cpp
  hybrid_sign_verify.cpp
  i2p.cpp
  integer.cpp
  key.cpp
  key_io.cpp
  kitchen_sink.cpp
  load_external_block_file.cpp
  locale.cpp
  merkle.cpp
  merkleblock.cpp
  message.cpp
  miniscript.cpp
  minisketch.cpp
  mini_miner.cpp
  mldsa.cpp
  mldsa_backend_diff.cpp
  mldsa_ref.cpp
  mr_descriptor_parse.cpp
  muhash.cpp
  multiplication_overflow.cpp
  net.cpp
  net_permissions.cpp
  netaddress.cpp
  netbase_dns_lookup.cpp
  node_eviction.cpp
  overflow.cpp
  p2p_handshake.cpp
  p2p_headers_presync.cpp
  p2p_private_broadcast.cpp
  p2p_transport_serialization.cpp
  pcp.cpp
  package_eval.cpp
  parse_hd_keypath.cpp
  parse_iso8601.cpp
  parse_numbers.cpp
  parse_script.cpp
  parse_univalue.cpp
  partially_downloaded_block.cpp
  policy_estimator_io.cpp
  poolresource.cpp
  pow.cpp
  prevector.cpp
  primitives_transaction.cpp
  private_broadcast.cpp
  process_message.cpp
  process_messages.cpp
  protocol.cpp
  psbt.cpp
  psbt_p2mr.cpp
  random.cpp
  rbf.cpp
  rolling_bloom_filter.cpp
  rpc.cpp
  script.cpp
  script_assets_test_minimizer.cpp
  script_descriptor_cache.cpp
  script_flags.cpp
  script_format.cpp
  script_interpreter.cpp
  script_ops.cpp
  script_parsing.cpp
  script_sigcache.cpp
  script_sign.cpp
  scriptnum_ops.cpp
  secp256k1_ec_seckey_import_export_der.cpp
  secp256k1_ecdsa_signature_parse_der_lax.cpp
  signature_checker.cpp
  signet.cpp
  socks5.cpp
  span.cpp
  string.cpp
  strprintf.cpp
  system.cpp
  threadpool.cpp
  timeoffsets.cpp
  torcontrol.cpp
  transaction.cpp
  txdownloadman.cpp
  tx_in.cpp
  tx_out.cpp
  tx_pool.cpp
  txgraph.cpp
  txorphan.cpp
  txrequest.cpp
  utxo_snapshot.cpp
  utxo_total_supply.cpp
  validation_load_mempool.cpp
  vecdeque.cpp
  versionbits.cpp
)

if(ENABLE_IPC)
  add_subdirectory(${PROJECT_SOURCE_DIR}/src/ipc/test/fuzz ipc)
endif()

add_windows_application_manifest(fuzz)

# Reference copy of mldsa-native for the mldsa_backend_diff target only: always portable C, "mldsa_ref" namespace
# prefix (see mldsa_ref_config.h), never BITCOIN_MLDSA_NATIVE_BACKEND or the assembly. With
# -DWITH_MLDSA_NATIVE_BACKEND=ON the target compares the native production build against portable C.
foreach(level 44 87)
  if(level EQUAL 44)
    set(mldsa_ref_shared MLD_CONFIG_MULTILEVEL_WITH_SHARED)
  else()
    set(mldsa_ref_shared MLD_CONFIG_MULTILEVEL_NO_SHARED)
  endif()
  add_library(mldsa_ref_${level} OBJECT EXCLUDE_FROM_ALL ${PROJECT_SOURCE_DIR}/src/mldsa/mldsa/mldsa_native.c)
  target_compile_definitions(mldsa_ref_${level} PRIVATE
    MLD_CONFIG_PARAMETER_SET=${level}
    ${mldsa_ref_shared}
    "MLD_CONFIG_FILE=\"${CMAKE_CURRENT_SOURCE_DIR}/mldsa_ref_config.h\""
  )
  target_link_libraries(mldsa_ref_${level} PRIVATE mldsa_native_interface)
  set_target_properties(mldsa_ref_${level} PROPERTIES
    C_STANDARD 99
    POSITION_INDEPENDENT_CODE ON
    COMPILE_WARNING_AS_ERROR OFF
  )
  target_sources(fuzz PRIVATE $<TARGET_OBJECTS:mldsa_ref_${level}>)
endforeach()


target_link_libraries(fuzz
  core_interface
  fuzzer_interface
  test_fuzz
  bitcoin_cli
  bitcoin_common
  bitcoin_util
  minisketch
  leveldb
  univalue
  secp256k1
  Boost::headers
)

if(ENABLE_WALLET)
  add_subdirectory(${PROJECT_SOURCE_DIR}/src/wallet/test/fuzz wallet)
endif()
