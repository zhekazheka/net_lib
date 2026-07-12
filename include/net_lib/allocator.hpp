#pragma once

#include <cstddef>
#include <new>

namespace net
{

// The only place net_lib ever acquires memory. Host::create() computes the
// total budget from HostConfig, performs ONE allocation through this hook,
// and carves it with arenas; destruction is one deallocation. Users supply
// their own backing memory by replacing the callbacks.
struct AllocatorCallbacks
{
    void* (*allocate)(std::size_t size, std::size_t align, void* user);
    void (*deallocate)(void* ptr, void* user);
    void* user;

    // Wraps global aligned operator new/delete. Under -fno-exceptions a
    // failed allocation terminates: OOM aborts (solution-wide policy).
    [[nodiscard]] static auto default_callbacks() noexcept -> AllocatorCallbacks
    {
        return AllocatorCallbacks{
            [](std::size_t size, std::size_t align, void*) -> void*
            { return ::operator new(size, std::align_val_t{align}); },
            [](void* ptr, void*) { ::operator delete(ptr); },
            nullptr,
        };
    }
};

} // namespace net
