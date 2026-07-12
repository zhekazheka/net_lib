#pragma once

#include <cstdint>
#include <net_lib/arena.hpp>
#include <net_lib/assert.hpp>
#include <new>
#include <type_traits>

namespace net
{

// Fixed-capacity object pool over an arena slab plus a free-list of indices.
// acquire() returning nullptr is the NORMAL backpressure branch (e.g. a
// reliable send queue is full -> send_queue_full to the user), never a bug.
// Records are cross-referenced by index (index_of/at), not by pointer.
template <typename T> class Pool
{
    static_assert(std::is_trivially_destructible_v<T>,
                  "Pool slots are recycled without running destructors");

  public:
    Pool() = default;

    Pool(Arena& arena, std::uint32_t capacity)
        : m_slab{arena.allocate_array<T>(capacity).data()},
          m_free_indices{arena.allocate_array<std::uint32_t>(capacity).data()},
          m_live{arena.allocate_array<std::uint8_t>(capacity).data()}, m_capacity{capacity},
          m_free_count{capacity}
    {
        NET_ASSERT(m_slab != nullptr && m_free_indices != nullptr,
                   "Pool: arena exhausted during construction");
        for (std::uint32_t i = 0; i < capacity; ++i)
        {
            // Pop order is ascending: index 0 first.
            m_free_indices[i] = capacity - 1 - i;
        }
    }

    [[nodiscard]] auto acquire() -> T*
    {
        if (m_free_count == 0)
        {
            return nullptr; // backpressure, not a bug
        }
        const std::uint32_t index = m_free_indices[--m_free_count];
        m_live[index] = 1;
        return new (&m_slab[index]) T{};
    }

    void release(T* object)
    {
        const std::uint32_t index = index_of(object);
        NET_ASSERT(m_live[index] == 1, "Pool: double release");
        m_live[index] = 0;
        m_free_indices[m_free_count++] = index;
    }

    [[nodiscard]] auto index_of(const T* object) const -> std::uint32_t
    {
        NET_ASSERT(object >= m_slab && object < m_slab + m_capacity, "Pool: foreign pointer");
        return static_cast<std::uint32_t>(object - m_slab);
    }

    [[nodiscard]] auto at(std::uint32_t index) -> T*
    {
        NET_ASSERT(index < m_capacity, "Pool: index out of range");
        NET_ASSERT(m_live[index] == 1, "Pool: access to released slot");
        return &m_slab[index];
    }

    [[nodiscard]] auto capacity() const -> std::uint32_t { return m_capacity; }
    [[nodiscard]] auto available() const -> std::uint32_t { return m_free_count; }
    [[nodiscard]] auto active() const -> std::uint32_t { return m_capacity - m_free_count; }

  private:
    T* m_slab = nullptr;
    std::uint32_t* m_free_indices = nullptr;
    std::uint8_t* m_live = nullptr;
    std::uint32_t m_capacity = 0;
    std::uint32_t m_free_count = 0;
};

} // namespace net
