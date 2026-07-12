# net_lib

A lean, fast, data-oriented C++23 game networking library.

- **Reliable UDP** with independent channel lanes (unreliable, unreliable-sequenced, reliable-ordered, reliable-unordered) — no head-of-line blocking
- **Secure by default**: Noise-IK-shaped encrypted handshake, per-packet AEAD (ChaCha20-Poly1305), replay protection, amplification-safe connect
- **Zero-allocation steady state**: one allocation at host creation, arena/pool/ring internals, bounded per-peer budgets
- **Unified peer model**: a dedicated server or a P2P star host is just a peer that accepts connections
- **Swappable transport**: sans-I/O seam designed so a QUIC backend can replace reliable UDP without touching upper layers
- **No exceptions, no RTTI**: errors are `std::expected` values; hostile packets are normal data-path branches
- Built on [dod_core](../dod_core) (ECS): peers are entities, the network tick is a system graph

## Build

```sh
cmake -B build -G Ninja
cmake --build build
ctest --test-dir build
```

Requires: Clang (C++23), CMake ≥ 3.25, Ninja, libsodium (system package), and a dod_core checkout as a sibling directory (or installed via `CMAKE_PREFIX_PATH`).

## Consume

```cmake
find_package(net_lib REQUIRED)        # or add_subdirectory(net_lib)
target_link_libraries(my_game PRIVATE net::net_lib)
```
