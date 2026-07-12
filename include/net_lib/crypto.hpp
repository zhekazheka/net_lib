#pragma once

// Cryptography surface of net_lib. Wraps libsodium; no libsodium types appear
// in any public header (<sodium.h> is included only in src/crypto.cpp and
// src/handshake.cpp; sodium stays a PRIVATE dependency).
//
// Per-packet AEAD is ChaCha20-Poly1305 IETF with nonce = 4 zero bytes || the
// 64-bit packet sequence (little-endian): the sequence doubles as the nonce,
// so tampering with it breaks the tag, and replay is handled by ReplayWindow.

#include <array>
#include <cstdint>
#include <net_lib/error.hpp>
#include <net_lib/types.hpp>

namespace net
{

inline constexpr std::size_t k_key_size = 32;
inline constexpr std::size_t k_aead_overhead = 16; // Poly1305 tag

// Process-wide initialization (sodium_init). Call once before any other
// net_lib function; safe to call multiple times.
[[nodiscard]] auto crypto_init() -> NetResult<void>;

struct PublicKey
{
    std::array<std::uint8_t, k_key_size> bytes{};

    [[nodiscard]] auto operator==(const PublicKey&) const -> bool = default;
};

// Wiped on destruction and on move-from. Non-copyable: key material is moved
// along exactly one ownership path (handshake -> session state).
class SecretKey
{
  public:
    SecretKey() = default;
    SecretKey(const SecretKey&) = delete;
    auto operator=(const SecretKey&) -> SecretKey& = delete;
    SecretKey(SecretKey&& other) noexcept;
    auto operator=(SecretKey&& other) noexcept -> SecretKey&;
    ~SecretKey();

    [[nodiscard]] auto bytes() -> std::span<std::uint8_t> { return m_bytes; }
    [[nodiscard]] auto bytes() const -> std::span<const std::uint8_t> { return m_bytes; }

  private:
    std::array<std::uint8_t, k_key_size> m_bytes{};
};

// X25519 identity or ephemeral pair.
struct KeyPair
{
    PublicKey public_key;
    SecretKey secret_key;

    [[nodiscard]] static auto generate() -> KeyPair;
};

// Directional session keys derived by the handshake: each direction has its
// own key, so both crypto-sequence spaces start at 0 without nonce reuse.
struct SessionKeys
{
    SecretKey send_key;
    SecretKey recv_key;
};

// Seals plaintext into out (needs plaintext.size() + k_aead_overhead bytes;
// asserted). Infallible with correctly sized buffers; returns bytes written.
auto aead_seal(ByteSpan out, ConstByteSpan plaintext, ConstByteSpan aad, std::uint64_t sequence,
               const SecretKey& key) -> std::size_t;

// Opens ciphertext into out (needs ciphertext.size() - k_aead_overhead bytes).
// decrypt_failed is the hostile-input branch: wrong key, wrong sequence,
// tampered bytes, tampered AAD, or truncated input.
[[nodiscard]] auto aead_open(ByteSpan out, ConstByteSpan ciphertext, ConstByteSpan aad,
                             std::uint64_t sequence, const SecretKey& key)
    -> NetResult<std::size_t>;

void random_bytes(ByteSpan out);

} // namespace net
