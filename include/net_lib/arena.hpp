#pragma once

#include <cstddef>
#include <cstdint>
#include <net_lib/assert.hpp>
#include <new>
#include <span>
#include <type_traits>
#include <utility>

namespace net
{

// Linear allocator over a borrowed block. Two lifetime classes in net_lib:
// the host arena (carved once at Host::create, never reset) and the scratch
// arena (reset at the top of every update()).
//
// Exhaustion is a sizing bug, not a runtime condition: NET_ASSERT in debug,
// nullptr in release (callers on the datagram path treat nullptr as drop).
class Arena
{
  public:
    Arena() = default;

    explicit Arena(std::span<std::uint8_t> memory) : m_memory{memory} {}

    [[nodiscard]] auto allocate(std::size_t size, std::size_t align) -> void*
    {
        NET_ASSERT(align != 0 && (align & (align - 1)) == 0, "Arena: align must be a power of two");

        const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(m_memory.data());
        const std::size_t aligned = (m_offset + (align - 1)) & ~(align - 1);
        // Alignment of the offset only works if the block base is at least as
        // aligned; the backing allocation must honor k_max_align.
        NET_ASSERT((base & (align - 1)) == 0, "Arena: backing block under-aligned for request");

        if (aligned + size > m_memory.size())
        {
            NET_ASSERT(false, "Arena: exhausted (sizing bug — grow the budget)");
            return nullptr;
        }

        m_offset = aligned + size;
        return m_memory.data() + aligned;
    }

    // Typed array of default-initialized Ts. T must be trivially destructible:
    // arena memory is released wholesale, destructors never run.
    template <typename T> [[nodiscard]] auto allocate_array(std::size_t count) -> std::span<T>
    {
        static_assert(std::is_trivially_destructible_v<T>,
                      "Arena arrays are never destroyed element-wise");
        void* memory = allocate(count * sizeof(T), alignof(T));
        if (memory == nullptr)
        {
            return {};
        }
        T* data = new (memory) T[count]{};
        return {data, count};
    }

    // Single arena-placed object (e.g. per-peer governor instances).
    template <typename T, typename... Args> [[nodiscard]] auto create(Args&&... args) -> T*
    {
        static_assert(std::is_trivially_destructible_v<T>, "Arena objects are never destroyed");
        void* memory = allocate(sizeof(T), alignof(T));
        if (memory == nullptr)
        {
            return nullptr;
        }
        return new (memory) T(std::forward<Args>(args)...);
    }

    void reset() { m_offset = 0; }

    [[nodiscard]] auto used() const -> std::size_t { return m_offset; }
    [[nodiscard]] auto capacity() const -> std::size_t { return m_memory.size(); }
    [[nodiscard]] auto remaining() const -> std::size_t { return m_memory.size() - m_offset; }

    // The alignment every arena backing block must satisfy (largest alignment
    // net_lib ever requests from an arena).
    static constexpr std::size_t k_max_align = alignof(std::max_align_t);

  private:
    std::span<std::uint8_t> m_memory;
    std::size_t m_offset = 0;
};

} // namespace net
