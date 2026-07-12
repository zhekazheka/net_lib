#pragma once

#include <bit>
#include <cstdint>
#include <net_lib/arena.hpp>
#include <net_lib/assert.hpp>
#include <type_traits>

namespace net
{

// Fixed-capacity FIFO ring over an arena slab. Capacity is rounded up to a
// power of two (mask indexing). push() returning false is the normal
// bounded-queue backpressure branch.
template <typename T> class RingBuffer
{
    static_assert(std::is_trivially_copyable_v<T> && std::is_trivially_destructible_v<T>,
                  "RingBuffer stores by copy and never destroys");

  public:
    RingBuffer() = default;

    RingBuffer(Arena& arena, std::uint32_t min_capacity)
        : m_capacity{std::bit_ceil(min_capacity)},
          m_data{arena.allocate_array<T>(m_capacity).data()}
    {
        NET_ASSERT(min_capacity > 0, "RingBuffer: zero capacity");
        NET_ASSERT(m_data != nullptr, "RingBuffer: arena exhausted during construction");
    }

    [[nodiscard]] auto push(const T& value) -> bool
    {
        if (size() == m_capacity)
        {
            return false;
        }
        m_data[m_head & (m_capacity - 1)] = value;
        ++m_head;
        return true;
    }

    [[nodiscard]] auto pop(T& out) -> bool
    {
        if (m_head == m_tail)
        {
            return false;
        }
        out = m_data[m_tail & (m_capacity - 1)];
        ++m_tail;
        return true;
    }

    [[nodiscard]] auto peek() -> T*
    {
        return m_head == m_tail ? nullptr : &m_data[m_tail & (m_capacity - 1)];
    }

    void clear() { m_tail = m_head; }

    [[nodiscard]] auto size() const -> std::uint32_t { return m_head - m_tail; }
    [[nodiscard]] auto empty() const -> bool { return m_head == m_tail; }
    [[nodiscard]] auto full() const -> bool { return size() == m_capacity; }
    [[nodiscard]] auto capacity() const -> std::uint32_t { return m_capacity; }

  private:
    std::uint32_t m_capacity = 0;
    T* m_data = nullptr;
    // Monotonic counters; wrap-safe because capacity is a power of two and
    // size is computed as an unsigned difference.
    std::uint32_t m_head = 0;
    std::uint32_t m_tail = 0;
};

} // namespace net
