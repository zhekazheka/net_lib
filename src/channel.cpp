#include <cstring>
#include <net_lib/channel.hpp>
#include <net_lib/sequence_buffer.hpp>
#include <net_lib/serialize.hpp>

namespace net
{

namespace
{

constexpr std::uint32_t k_id_empty = 0xFFFFFFFF;

} // namespace

Channel::Channel(Arena& arena, ChannelId id, const ChannelConfig& config)
    : m_config{config}, m_id{id},
      m_send_slab{
          arena
              .allocate_array<std::uint8_t>(static_cast<std::size_t>(config.message_capacity) *
                                            config.max_message_size)
              .data()},
      m_send_entries{arena.allocate_array<SendEntry>(config.message_capacity).data()},
      m_recv_slab{
          arena
              .allocate_array<std::uint8_t>(static_cast<std::size_t>(config.message_capacity) *
                                            config.max_message_size)
              .data()},
      m_recv_ids{arena.allocate_array<std::uint32_t>(config.message_capacity).data()},
      m_recv_sizes{arena.allocate_array<std::uint32_t>(config.message_capacity).data()},
      m_delivery{arena, config.message_capacity},
      m_discard{arena.allocate_array<std::uint8_t>(config.max_message_size).data()}
{
    NET_ASSERT(config.message_capacity > 0 && config.message_capacity <= 16384,
               "Channel: capacity must be in [1, 16384] (u16 window semantics)");
    NET_ASSERT(config.max_message_size > 0, "Channel: zero max_message_size");
    for (std::uint32_t i = 0; i < config.message_capacity; ++i)
    {
        m_recv_ids[i] = k_id_empty;
    }
}

auto Channel::varint_size(std::uint64_t value) -> std::uint32_t
{
    std::uint32_t size = 1;
    while (value >= 0x80)
    {
        value >>= 7;
        ++size;
    }
    return size;
}

auto Channel::send(ConstByteSpan message, double now) -> NetResult<void>
{
    (void)now;
    if (message.size() > m_config.max_message_size)
    {
        return make_error(NetErrorCode::message_too_large, m_id);
    }
    const auto window = static_cast<std::uint16_t>(m_next_send_id - m_send_cursor);
    if (window >= m_config.message_capacity)
    {
        return make_error(NetErrorCode::send_queue_full, m_id);
    }

    const std::uint32_t slot = m_next_send_id % m_config.message_capacity;
    std::memcpy(m_send_slab + static_cast<std::size_t>(slot) * m_config.max_message_size,
                message.data(), message.size());
    m_send_entries[slot] = SendEntry{.last_send_time = 0.0,
                                     .size = static_cast<std::uint32_t>(message.size()),
                                     .queued = true,
                                     .ever_sent = false};
    ++m_next_send_id;
    return {};
}

auto Channel::has_sendable(double now) const -> bool
{
    for (std::uint16_t id = m_send_cursor; id != m_next_send_id; ++id)
    {
        const SendEntry& entry = m_send_entries[id % m_config.message_capacity];
        if (!entry.queued)
        {
            continue;
        }
        if (!reliable() || !entry.ever_sent ||
            now - entry.last_send_time >= static_cast<double>(m_config.resend_time))
        {
            return true;
        }
    }
    return false;
}

auto Channel::pack(BitWriter& writer, std::uint32_t max_bytes, double now,
                   std::span<std::uint16_t> out_message_ids) -> PackResult
{
    PackResult result;

    for (std::uint16_t id = m_send_cursor; id != m_next_send_id; ++id)
    {
        const std::uint32_t slot = id % m_config.message_capacity;
        SendEntry& entry = m_send_entries[slot];
        if (!entry.queued)
        {
            continue; // reliable: acked hole in the window
        }
        if (reliable() && entry.ever_sent &&
            now - entry.last_send_time < static_cast<double>(m_config.resend_time))
        {
            continue; // in flight, not yet due for resend
        }
        if (reliable() && result.message_count >= out_message_ids.size())
        {
            break; // per-packet id budget exhausted
        }

        // Exact record cost (the payload stream is byte-aligned throughout).
        const std::uint32_t record_bytes = record_overhead() + varint_size(entry.size) + entry.size;
        if (result.bytes_written + record_bytes > max_bytes)
        {
            break; // walking oldest-first: stop rather than starve order
        }

        std::uint32_t channel_id = m_id;
        std::uint32_t message_id = id;
        bool ok = writer.write_bits(channel_id, 8);
        if (is_typed())
        {
            ok = ok && writer.write_bits(message_id, 16);
        }
        std::uint64_t length = entry.size;
        while (true)
        {
            std::uint32_t group = static_cast<std::uint32_t>(length & 0x7F);
            length >>= 7;
            if (length != 0)
            {
                group |= 0x80;
            }
            ok = ok && writer.write_bits(group, 8);
            if (length == 0)
            {
                break;
            }
        }
        ok = ok && writer.write_bytes(
                       {m_send_slab + static_cast<std::size_t>(slot) * m_config.max_message_size,
                        entry.size});
        NET_ASSERT(ok, "Channel::pack: writer overflow despite byte-budget check");
        if (!ok)
        {
            break;
        }

        entry.last_send_time = now;
        entry.ever_sent = true;
        result.bytes_written += record_bytes;
        if (reliable())
        {
            out_message_ids[result.message_count] = id;
        }
        else
        {
            entry.queued = false; // fire once
        }
        ++result.message_count;
    }

    if (!reliable())
    {
        while (m_send_cursor != m_next_send_id &&
               !m_send_entries[m_send_cursor % m_config.message_capacity].queued)
        {
            ++m_send_cursor;
        }
    }
    return result;
}

void Channel::on_message_acked(std::uint16_t message_id)
{
    if (!reliable())
    {
        return;
    }
    const auto window_offset = static_cast<std::uint16_t>(message_id - m_send_cursor);
    const auto window_size = static_cast<std::uint16_t>(m_next_send_id - m_send_cursor);
    if (window_offset >= window_size)
    {
        return; // already retired (duplicate ack) or never sent
    }
    m_send_entries[message_id % m_config.message_capacity].queued = false;
    while (m_send_cursor != m_next_send_id &&
           !m_send_entries[m_send_cursor % m_config.message_capacity].queued)
    {
        ++m_send_cursor;
    }
}

auto Channel::unpack(BitReader& reader) -> bool
{
    std::uint16_t id = 0;
    if (is_typed())
    {
        std::uint32_t raw = 0;
        if (!reader.read_bits(raw, 16))
        {
            return false;
        }
        id = static_cast<std::uint16_t>(raw);
    }

    std::uint64_t length = 0;
    for (int group = 0;; ++group)
    {
        if (group == 10)
        {
            return false; // hostile: unterminated varint
        }
        std::uint32_t byte = 0;
        if (!reader.read_bits(byte, 8))
        {
            return false;
        }
        length |= static_cast<std::uint64_t>(byte & 0x7F) << (group * 7);
        if ((byte & 0x80) == 0)
        {
            break;
        }
    }
    if (length > m_config.max_message_size)
    {
        return false; // hostile: larger than this channel allows
    }
    const auto size = static_cast<std::uint32_t>(length);

    // Decide where the bytes land BEFORE reading (the stream must always be
    // consumed, even for duplicates/stale messages -> the discard slot).
    std::uint8_t* destination = m_discard;
    bool store = false;
    std::uint32_t slot = 0;

    switch (m_config.type)
    {
    case ChannelType::unreliable:
        store = !m_delivery.full();
        break;
    case ChannelType::unreliable_sequenced:
        // Newest-wins: only strictly newer than anything seen.
        store =
            (!m_received_any || sequence_greater_than(id, m_newest_received)) && !m_delivery.full();
        break;
    case ChannelType::reliable_unordered:
    {
        // Dedup window: seen ids are marked in m_recv_ids by slot.
        const std::uint32_t dedup_slot = id % m_config.message_capacity;
        const bool seen = m_recv_ids[dedup_slot] == id;
        const bool too_old =
            m_received_any && sequence_difference(m_newest_received, id) >=
                                  static_cast<std::int32_t>(m_config.message_capacity);
        store = !seen && !too_old && !m_delivery.full();
        break;
    }
    case ChannelType::reliable_ordered:
    {
        const auto offset = static_cast<std::uint16_t>(id - m_next_receive_id);
        if (offset < m_config.message_capacity) // inside the delivery window
        {
            slot = id % m_config.message_capacity;
            store = m_recv_ids[slot] != id; // not already buffered
        }
        break;
    }
    }

    if (store)
    {
        if (m_config.type != ChannelType::reliable_ordered)
        {
            slot = m_recv_write_slot;
            m_recv_write_slot = (m_recv_write_slot + 1) % m_config.message_capacity;
        }
        destination = m_recv_slab + static_cast<std::size_t>(slot) * m_config.max_message_size;
    }
    else if (m_config.type != ChannelType::reliable_ordered ||
             static_cast<std::uint16_t>(id - m_next_receive_id) >= m_config.message_capacity)
    {
        ++m_dropped_receives;
    }

    if (!reader.read_bytes({destination, size}))
    {
        return false;
    }
    if (!store)
    {
        return true; // consumed and dropped (dup/stale/full)
    }

    switch (m_config.type)
    {
    case ChannelType::unreliable:
        (void)m_delivery.push(DeliveryRecord{slot, size});
        break;
    case ChannelType::unreliable_sequenced:
        m_newest_received = id;
        m_received_any = true;
        (void)m_delivery.push(DeliveryRecord{slot, size});
        break;
    case ChannelType::reliable_unordered:
        m_recv_ids[id % m_config.message_capacity] = id;
        if (!m_received_any || sequence_greater_than(id, m_newest_received))
        {
            m_newest_received = id;
        }
        m_received_any = true;
        (void)m_delivery.push(DeliveryRecord{slot, size});
        break;
    case ChannelType::reliable_ordered:
        m_recv_ids[slot] = id;
        m_recv_sizes[slot] = size;
        break;
    }
    return true;
}

auto Channel::poll_receive(ConstByteSpan& out_message) -> bool
{
    if (m_config.type == ChannelType::reliable_ordered)
    {
        const std::uint32_t slot = m_next_receive_id % m_config.message_capacity;
        if (m_recv_ids[slot] != m_next_receive_id)
        {
            return false; // next-in-order not here yet
        }
        out_message = {m_recv_slab + static_cast<std::size_t>(slot) * m_config.max_message_size,
                       m_recv_sizes[slot]};
        m_recv_ids[slot] = k_id_empty;
        ++m_next_receive_id;
        return true;
    }

    DeliveryRecord record;
    if (!m_delivery.pop(record))
    {
        return false;
    }
    out_message = {m_recv_slab + static_cast<std::size_t>(record.slot) * m_config.max_message_size,
                   record.size};
    return true;
}

} // namespace net
