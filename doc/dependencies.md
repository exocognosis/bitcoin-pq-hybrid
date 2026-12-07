# Dependencies

These are the dependencies used by Bitcoin Core.
You can find installation instructions in the `/doc/build-*.md` file for your platform, or self-compile
them using [depends](/depends/README.md).

## Compiler

Bitcoin Core requires one of the following compilers.

| Toolchain | Minimum required |
| --- | --- |
| [Clang](https://clang.llvm.org) | [17.0](https://github.com/bitcoin/bitcoin/pull/33555) |
| [GCC](https://gcc.gnu.org) | [12.1](https://github.com/bitcoin/bitcoin/pull/33842) |
| [Xcode CLT](/doc/build-osx.md) | [16.2](https://github.com/bitcoin/bitcoin/pull/33932) |
| [MSVC](/doc/build-windows-msvc.md) | [18.3](https://github.com/bitcoin/bitcoin/pull/33861) |

## Required

### Build

| Dependency | Releases | Minimum required |
| --- | --- | --- |
| [Boost](../depends/packages/boost.mk) | [link](https://www.boost.org/users/download/) | [1.74.0](https://github.com/bitcoin/bitcoin/pull/34107) |
| CMake | [link](https://cmake.org/) | [3.22](https://github.com/bitcoin/bitcoin/pull/30454) |

### Runtime

| Dependency | Releases | Minimum required |
| --- | --- | --- |
| glibc | [link](https://www.gnu.org/software/libc/) | [2.31](https://github.com/bitcoin/bitcoin/pull/29987)

## Optional

### Build

| Dependency | Releases | Minimum required |
| --- | --- | --- |
| [Cap'n Proto](../depends/packages/native_capnp.mk) ([IPC](multiprocess.md)) | [link](https://capnproto.org/) | [0.7.1](https://github.com/bitcoin/bitcoin/pull/33241) |
| [libmultiprocess](../depends/packages/native_libmultiprocess.mk) ([IPC](multiprocess.md)) | [link](https://github.com/bitcoin-core/libmultiprocess/tags) | [v7.0-pre1](https://github.com/bitcoin/bitcoin/pull/33517) |
| Python (scripts, tests) | [link](https://www.python.org) | [3.10](https://github.com/bitcoin/bitcoin/pull/30527) |
| [Qt](../depends/packages/qt.mk) (gui) | [link](https://download.qt.io/archive/qt/) | [6.2](https://github.com/bitcoin/bitcoin/pull/30997) |
| [qrencode](../depends/packages/qrencode.mk) (gui) | [link](https://fukuchi.org/works/qrencode/) | N/A |
| [SQLite](../depends/packages/sqlite.mk) (wallet) | [link](https://sqlite.org) | [3.7.17](https://github.com/bitcoin/bitcoin/pull/19077) |
| [systemtap](../depends/packages/systemtap.mk) ([tracing](tracing.md)) | [link](https://sourceware.org/systemtap/) | N/A |
| [ZeroMQ](../depends/packages/zeromq.mk) (notifications) | [link](https://github.com/zeromq/libzmq/releases) | 4.0.0 |

### Runtime

| Dependency | Releases | Minimum required |
| --- | --- | --- |
| [Fontconfig](../depends/packages/fontconfig.mk) (gui) | [link](https://www.freedesktop.org/wiki/Software/fontconfig/) | 2.6 |
| [FreeType](../depends/packages/freetype.mk) (gui) | [link](https://freetype.org) | 2.3.0 |

### Vendored (hybrid ML-DSA fork)

| Dependency | Location | Version | License |
| --- | --- | --- | --- |
| [mldsa-native](https://github.com/pq-code-package/mldsa-native) (FIPS 204 ML-DSA-44/87; portable C; opt-in AArch64/x86-64 AVX2 asm via `WITH_MLDSA_NATIVE_BACKEND`, default OFF) | `src/mldsa` (git subtree, squashed) | v2.1.0 (c9999d775) | Apache-2.0 OR ISC OR MIT (see `src/mldsa/LICENSE`) |

mldsa-native audit notes (issue #8):
- Zeroization (by inspection of sign.c, poly_kl.c, polyvec_lazy.c, fips202.c): the secret intermediates of keygen and signing (`MLD_ALLOC`/`MLD_FREE` buffers such as the seed
  buffer, `s1`/`s2`/`t0` in NTT form, `y`, `w0`, the challenge, the SHAKE states) are wiped with `mld_zeroize`
  (`memset` followed by an `asm volatile` memory barrier) before return, and the outputs are wiped on failure. Our
  config does not override `MLD_CONFIG_CUSTOM_ZEROIZE`/`MLD_CONFIG_NO_ASM`. Stack residue from compiler spills and
  copies is not covered (upstream says so). Production callers (`CMLDSAKey`) keep secret keys in `secure_allocator` memory.
- Constant time: upstream's claims (asm free of secret-dependent branches and memory access, HOL Light proofs for the
  AArch64/x86-64 kernels, valgrind-based tests of the C code; `rej_uniform` on public data is deliberately variable
  time) are expected to apply, since our configuration keeps the inline-asm value barriers; constant-time behaviour
  of this build is unverified (no valgrind/ct-grind or `scripts/check-binary` run; macOS arm64 has no valgrind). The
  Apple DIT (Data-Independent Timing) bit is not set.
- Hardening: the mldsa objects get `core_interface`'s compile options (stack protector, `_FORTIFY_SOURCE`,
  stack-clash and CET/BTI flags where the compiler supports them) and `sanitize_interface`. The x86-64 asm emits
  `endbr64` under `-fcf-protection`. The AArch64 asm has no BTI landing pads.
- `WITH_MLDSA_NATIVE_BACKEND` defaults OFF on every platform. ML-DSA verification is consensus-critical: enabling
  the native backend risks consensus divergence until there is (a) a differential fuzz target comparing native and
  portable (separate namespace prefix) accept/reject results, and (b) CI on x86-64 with and without AVX2 and on Linux
  AArch64. Use it only for opt-in benchmarking.
