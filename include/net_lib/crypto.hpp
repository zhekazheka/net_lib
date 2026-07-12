#pragma once

// Cryptography surface of net_lib. Wraps libsodium; no libsodium types appear
// in any public header (<sodium.h> is included only in src/crypto.cpp and
// src/handshake.cpp; sodium stays a PRIVATE dependency).

#include <net_lib/error.hpp>

namespace net
{

// Process-wide initialization (sodium_init). Call once before any other
// net_lib function; safe to call multiple times.
[[nodiscard]] auto crypto_init() -> NetResult<void>;

} // namespace net
