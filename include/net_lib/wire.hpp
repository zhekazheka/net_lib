#pragma once

#include <array>
#include <cstdint>
#include <net_lib/crypto.hpp>
#include <net_lib/error.hpp>
#include <net_lib/sequence_buffer.hpp>
#include <net_lib/serialize.hpp>
#include <net_lib/types.hpp>

namespace net
{

// ── Protocol constants ───────────────────────────────────────
inline constexpr std::uint32_t k_max_datagram_size = 1200; // fixed conservative MTU, no PMTUD
inline constexpr std::uint32_t k_fragment_size = 1024;
inline constexpr std::uint32_t k_max_fragments = 256; // loss-amplification: keep real use <= 4
inline constexpr std::uint32_t k_default_max_packet_size = 4096;
inline constexpr std::uint16_t k_protocol_version = 1;
inline constexpr std::uint32_t k_max_messages_per_packet = 64;

// Encrypted datagram framing: prefix u8 + crypto sequence u16 + Poly1305 tag.
inline constexpr std::size_t k_datagram_header_size = 3;
inline constexpr std::size_t k_datagram_overhead = k_datagram_header_size + k_aead_overhead;

enum class PacketType : std::uint8_t
{
    connection_request = 0,  // handshake m1 (padded to k_max_datagram_size)
    connection_response = 1, // handshake m2
    connection_denied = 2,   // sealed under session keys: unforgeable denial
    payload = 3,             // acks + channel data (keepalive = payload w/o messages)
    disconnect = 4,          // sealed, reason byte, fired redundantly, never acked
};
inline constexpr std::uint8_t k_max_packet_type = 4;

// ── AAD ──────────────────────────────────────────────────────
// Known to both sides, never on the wire:
// "netlib" || version u16 LE || protocol_id u64 LE || prefix u8.
struct DatagramAad
{
    std::array<std::uint8_t, 17> bytes;
};

[[nodiscard]] auto make_datagram_aad(std::uint64_t protocol_id, std::uint8_t prefix) -> DatagramAad;

// ── Encrypted datagram header ────────────────────────────────
// [0]    u8  prefix: packet type in the low nibble, high nibble reserved zero
//            (authenticated via AAD, not encrypted)
// [1..2] u16 truncated crypto sequence, little-endian
struct DatagramHeader
{
    PacketType type;
    std::uint16_t sequence; // truncated crypto sequence (reconstruct_sequence)
};

// Writes exactly k_datagram_header_size bytes.
auto encode_datagram_header(ByteSpan out, const DatagramHeader& header) -> std::size_t;

// Hostile-input branch: too short, unknown type, or non-zero reserved bits.
[[nodiscard]] auto decode_datagram_header(ConstByteSpan datagram) -> NetResult<DatagramHeader>;

// Cheap pre-decrypt peek used by the routing path (same checks on byte 0).
[[nodiscard]] auto peek_packet_type(ConstByteSpan datagram) -> NetResult<PacketType>;

// ── Payload plaintext header ─────────────────────────────────
// u8 flags (bit0 fragment, bit1 has_acks)
// [u16 ack + u32 ack_bits]   when has_acks
// u16 packet_sequence        (reliability space, NOT the crypto sequence)
// [u8 fragment_index + u8 fragment_count]   when fragment
// then: channel message records (channel layer) or fragment bytes.
struct PayloadHeader
{
    bool is_fragment = false;
    bool has_acks = false;
    std::uint16_t ack = 0;
    std::uint32_t ack_bits = 0;
    std::uint16_t packet_sequence = 0;
    std::uint8_t fragment_index = 0;
    std::uint8_t fragment_count = 0;
};

template <typename Stream>
[[nodiscard]] auto serialize_payload_header(Stream& stream, PayloadHeader& header) -> bool
{
    std::uint32_t flags = 0;
    if constexpr (Stream::is_writing || Stream::is_measuring)
    {
        flags = (header.is_fragment ? 1u : 0u) | (header.has_acks ? 2u : 0u);
    }
    if (!serialize_bits(stream, flags, 8))
    {
        return false;
    }
    if constexpr (Stream::is_reading)
    {
        if ((flags & ~3u) != 0)
        {
            return false; // hostile: reserved flag bits set
        }
        header.is_fragment = (flags & 1u) != 0;
        header.has_acks = (flags & 2u) != 0;
    }

    if (header.has_acks)
    {
        std::uint32_t ack = header.ack;
        std::uint32_t ack_bits = header.ack_bits;
        if (!serialize_bits(stream, ack, 16) || !serialize_bits(stream, ack_bits, 32))
        {
            return false;
        }
        if constexpr (Stream::is_reading)
        {
            header.ack = static_cast<std::uint16_t>(ack);
            header.ack_bits = ack_bits;
        }
    }

    std::uint32_t packet_sequence = header.packet_sequence;
    if (!serialize_bits(stream, packet_sequence, 16))
    {
        return false;
    }
    if constexpr (Stream::is_reading)
    {
        header.packet_sequence = static_cast<std::uint16_t>(packet_sequence);
    }

    if (header.is_fragment)
    {
        std::uint32_t index = header.fragment_index;
        std::uint32_t count = header.fragment_count;
        if (!serialize_bits(stream, index, 8) || !serialize_bits(stream, count, 8))
        {
            return false;
        }
        if constexpr (Stream::is_reading)
        {
            if (count == 0 || index >= count)
            {
                return false; // hostile: impossible fragment metadata
            }
            header.fragment_index = static_cast<std::uint8_t>(index);
            header.fragment_count = static_cast<std::uint8_t>(count);
        }
    }
    return true;
}

// ── Acks (redundant ack vector) ──────────────────────────────
// `ack` acknowledges the newest received packet_sequence; ack_bits bit i
// (0-based) acknowledges sequence (ack - 1 - i). Each ack is thereby repeated
// across ~32 subsequent packets: statistically lossless without retransmits.
struct AckRange
{
    std::uint16_t ack = 0;
    std::uint32_t ack_bits = 0;
};

template <typename T, std::uint32_t N>
[[nodiscard]] auto generate_acks(const SequenceBuffer<T, N>& received) -> AckRange
{
    NET_ASSERT(received.has_entries(), "generate_acks: nothing received yet");
    AckRange range;
    range.ack = received.newest();
    for (int i = 0; i < 32; ++i)
    {
        const auto sequence = static_cast<std::uint16_t>(range.ack - 1 - i);
        if (received.exists(sequence))
        {
            range.ack_bits |= 1u << i;
        }
    }
    return range;
}

// Invokes fn(sequence) for every sequence the range acknowledges.
template <typename Fn> void for_each_acked(const AckRange& range, Fn&& fn)
{
    fn(range.ack);
    for (int i = 0; i < 32; ++i)
    {
        if ((range.ack_bits & (1u << i)) != 0)
        {
            fn(static_cast<std::uint16_t>(range.ack - 1 - i));
        }
    }
}

} // namespace net
