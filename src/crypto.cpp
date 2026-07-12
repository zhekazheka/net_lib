#include <net_lib/crypto.hpp>
#include <sodium.h>

namespace net
{

auto crypto_init() -> NetResult<void>
{
    if (sodium_init() < 0)
    {
        return make_error(NetErrorCode::crypto_init_failed);
    }
    return {};
}

} // namespace net
