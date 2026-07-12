# net_lib

A lean, data-oriented game networking library: reliable UDP with a swappable sans-I/O transport seam (QUIC later), libsodium security, bitpacked serialization, zero-allocation steady state. Built on dod_core's ECS: peers are entities, per-peer state is components, the transport tick is a `dod::Schedule` of systems.

## Architecture

- **Memory** — `AllocatorCallbacks` hook, `Arena` (linear), `Pool<T>` (fixed free-list), `RingBuffer<T>`; one allocation at `Host::create`, zero in steady state
- **Serialization** — `BitWriter`/`BitReader` (64-bit words, over-read guarded), unified `serialize(Stream&, T&)` compiling to Write/Read/Measure
- **Transport seam** — sans-I/O `Transport` interface (bytes + clock in, events + datagrams out); `ReliableUdpTransport` is backend #1
- **Reliability** — Fiedler model: u16 sequences, ack + 32-bit ack_bits, packet acks decoupled from message reliability, 4 channel types as independent lanes
- **Security** — Noise-IK-shaped handshake (X25519/BLAKE2b via libsodium), per-packet ChaCha20-Poly1305 IETF, 256-entry replay windows; connect tokens arrive in M2
- **ECS** — peers pre-spawned in a private `dod::World` (zero structural mutation in steady state); pipeline: ingress → process → egress phases
- **Host** — `UdpSocket` + transport + pump; unified peer model (a server is a peer that accepts)

## Build

- C++23; `-fno-exceptions -fno-rtti` inherited PUBLIC from dod_core: errors are values (`std::expected<T, NetError>`), bugs are `NET_ASSERT`s; hostile packets are data-path branches, never asserts
- Static library output: `libnet_lib.a`
- Dependencies: dod_core (sibling checkout / installed / parent superbuild), libsodium (system, pkg-config, PRIVATE), Google Test via FetchContent
- Downstream consumption: `add_subdirectory()` or `find_package(net_lib)`

## Implementation Plan

Detailed plan with wire format, component tables, and phased implementation: `.claude/claude-plans/net_lib_foundation_plan.md` (in the solution root).
