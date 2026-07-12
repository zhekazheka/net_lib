#include <cstring>
#include <net_lib/assert.hpp>
#include <net_lib/crypto.hpp>
#include <sodium.h>

namespace net
{

namespace
{

void build_nonce(std::uint8_t (&nonce)[crypto_aead_chacha20poly1305_ietf_NPUBBYTES],
                 std::uint64_t sequence)
{
    static_assert(crypto_aead_chacha20poly1305_ietf_NPUBBYTES == 12);
    std::memset(nonce, 0, 4);
    std::memcpy(nonce + 4, &sequence, 8); // little-endian host (asserted in bit_writer.hpp)
}

} // namespace

auto crypto_init() -> NetResult<void>
{
    if (sodium_init() < 0)
    {
        return make_error(NetErrorCode::crypto_init_failed);
    }
    return {};
}

SecretKey::SecretKey(SecretKey&& other) noexcept : m_bytes{other.m_bytes}
{
    sodium_memzero(other.m_bytes.data(), other.m_bytes.size());
}

auto SecretKey::operator=(SecretKey&& other) noexcept -> SecretKey&
{
    if (this != &other)
    {
        m_bytes = other.m_bytes;
        sodium_memzero(other.m_bytes.data(), other.m_bytes.size());
    }
    return *this;
}

SecretKey::~SecretKey()
{
    sodium_memzero(m_bytes.data(), m_bytes.size());
}

auto KeyPair::generate() -> KeyPair
{
    static_assert(k_key_size == crypto_box_PUBLICKEYBYTES);
    static_assert(k_key_size == crypto_box_SECRETKEYBYTES);

    KeyPair pair;
    crypto_box_keypair(pair.public_key.bytes.data(), pair.secret_key.bytes().data());
    return pair;
}

auto aead_seal(ByteSpan out, ConstByteSpan plaintext, ConstByteSpan aad, std::uint64_t sequence,
               const SecretKey& key) -> std::size_t
{
    NET_ASSERT(out.size() >= plaintext.size() + k_aead_overhead,
               "aead_seal: output buffer too small");
    static_assert(k_aead_overhead == crypto_aead_chacha20poly1305_ietf_ABYTES);

    std::uint8_t nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES];
    build_nonce(nonce, sequence);

    unsigned long long ciphertext_length = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(out.data(), &ciphertext_length, plaintext.data(),
                                              plaintext.size(), aad.data(), aad.size(), nullptr,
                                              nonce, key.bytes().data());
    return static_cast<std::size_t>(ciphertext_length);
}

auto aead_open(ByteSpan out, ConstByteSpan ciphertext, ConstByteSpan aad, std::uint64_t sequence,
               const SecretKey& key) -> NetResult<std::size_t>
{
    if (ciphertext.size() < k_aead_overhead)
    {
        return make_error(NetErrorCode::decrypt_failed); // hostile: truncated
    }
    NET_ASSERT(out.size() >= ciphertext.size() - k_aead_overhead,
               "aead_open: output buffer too small");

    std::uint8_t nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES];
    build_nonce(nonce, sequence);

    unsigned long long plaintext_length = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(out.data(), &plaintext_length, nullptr,
                                                  ciphertext.data(), ciphertext.size(), aad.data(),
                                                  aad.size(), nonce, key.bytes().data()) != 0)
    {
        return make_error(NetErrorCode::decrypt_failed);
    }
    return static_cast<std::size_t>(plaintext_length);
}

void random_bytes(ByteSpan out)
{
    randombytes_buf(out.data(), out.size());
}

} // namespace net
