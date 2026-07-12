#pragma once

#include <cstdint>
#include <dod_core/entity.hpp>
#include <span>

namespace net
{

// Peers are entities in the Host's private dod::World; user code treats the
// handle as an opaque token (EnTT versioned handles provide ABA safety, and a
// per-slot connection epoch guards reuse — checked at API entry).
using PeerHandle = dod::Entity;

using ChannelId = std::uint8_t;

using ByteSpan = std::span<std::uint8_t>;
using ConstByteSpan = std::span<const std::uint8_t>;

inline constexpr std::uint32_t k_max_channels = 16;

} // namespace net
