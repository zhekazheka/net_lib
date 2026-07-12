#include <array>
#include <cstdint>
#include <cstring>
#include <gtest/gtest.h>
#include <net_lib/crypto.hpp>
#include <new>

namespace
{

class CryptoTest : public ::testing::Test
{
  protected:
    void SetUp() override { ASSERT_TRUE(net::crypto_init().has_value()); }
};

constexpr std::array<std::uint8_t, 6> k_aad{'n', 'e', 't', 'l', 'i', 'b'};

auto make_key() -> net::SecretKey
{
    net::SecretKey key;
    net::random_bytes(key.bytes());
    return key;
}

TEST_F(CryptoTest, SealOpenRoundTrip)
{
    const net::SecretKey key = make_key();
    const std::array<std::uint8_t, 11> plaintext{'h', 'e', 'l', 'l', 'o', ' ',
                                                 'w', 'o', 'r', 'l', 'd'};

    std::array<std::uint8_t, 11 + net::k_aead_overhead> sealed{};
    const std::size_t sealed_size = net::aead_seal(sealed, plaintext, k_aad, 42, key);
    EXPECT_EQ(sealed_size, plaintext.size() + net::k_aead_overhead);
    EXPECT_NE(std::memcmp(sealed.data(), plaintext.data(), plaintext.size()), 0);

    std::array<std::uint8_t, 11> opened{};
    const auto opened_size = net::aead_open(opened, sealed, k_aad, 42, key);
    ASSERT_TRUE(opened_size.has_value());
    EXPECT_EQ(*opened_size, plaintext.size());
    EXPECT_EQ(opened, plaintext);
}

TEST_F(CryptoTest, TamperedCiphertextFails)
{
    const net::SecretKey key = make_key();
    const std::array<std::uint8_t, 4> plaintext{1, 2, 3, 4};
    std::array<std::uint8_t, 4 + net::k_aead_overhead> sealed{};
    (void)net::aead_seal(sealed, plaintext, k_aad, 1, key);

    // Flip one bit anywhere: tag must fail.
    for (std::size_t i = 0; i < sealed.size(); ++i)
    {
        auto corrupted = sealed;
        corrupted[i] ^= 0x01;
        std::array<std::uint8_t, 4> opened{};
        const auto result = net::aead_open(opened, corrupted, k_aad, 1, key);
        ASSERT_FALSE(result.has_value()) << "byte " << i;
        EXPECT_EQ(result.error().code, net::NetErrorCode::decrypt_failed);
    }
}

TEST_F(CryptoTest, WrongAadWrongSequenceWrongKeyFail)
{
    const net::SecretKey key = make_key();
    const std::array<std::uint8_t, 4> plaintext{1, 2, 3, 4};
    std::array<std::uint8_t, 4 + net::k_aead_overhead> sealed{};
    (void)net::aead_seal(sealed, plaintext, k_aad, 7, key);

    std::array<std::uint8_t, 4> opened{};

    const std::array<std::uint8_t, 6> wrong_aad{'N', 'E', 'T', 'L', 'I', 'B'};
    EXPECT_FALSE(net::aead_open(opened, sealed, wrong_aad, 7, key).has_value());

    EXPECT_FALSE(net::aead_open(opened, sealed, k_aad, 8, key).has_value());

    const net::SecretKey other_key = make_key();
    EXPECT_FALSE(net::aead_open(opened, sealed, k_aad, 7, other_key).has_value());

    // Unmodified inputs still open (the failures above were not side effects).
    EXPECT_TRUE(net::aead_open(opened, sealed, k_aad, 7, key).has_value());
}

TEST_F(CryptoTest, TruncatedCiphertextFails)
{
    const net::SecretKey key = make_key();
    std::array<std::uint8_t, 8> short_input{};
    std::array<std::uint8_t, 8> out{};
    const auto result =
        net::aead_open(out, net::ConstByteSpan{short_input.data(), 8}, k_aad, 0, key);
    ASSERT_FALSE(result.has_value()); // shorter than the tag alone
    EXPECT_EQ(result.error().code, net::NetErrorCode::decrypt_failed);
}

TEST_F(CryptoTest, GeneratedKeyPairsAreDistinct)
{
    const net::KeyPair a = net::KeyPair::generate();
    const net::KeyPair b = net::KeyPair::generate();
    EXPECT_NE(a.public_key, b.public_key);

    bool secret_nonzero = false;
    for (const std::uint8_t byte : a.secret_key.bytes())
    {
        secret_nonzero |= byte != 0;
    }
    EXPECT_TRUE(secret_nonzero);
}

TEST_F(CryptoTest, SecretKeyWipedOnDestroyAndMove)
{
    alignas(net::SecretKey) std::uint8_t storage[sizeof(net::SecretKey)];
    auto* key = new (storage) net::SecretKey;
    net::random_bytes(key->bytes());
    key->~SecretKey();

    // The wiped object's storage must hold no key material.
    bool any_nonzero = false;
    for (const std::uint8_t byte : storage)
    {
        any_nonzero |= byte != 0;
    }
    EXPECT_FALSE(any_nonzero);

    net::SecretKey source = make_key();
    const net::SecretKey moved = std::move(source);
    bool source_nonzero = false;
    for (const std::uint8_t byte : source.bytes())
    {
        source_nonzero |= byte != 0;
    }
    EXPECT_FALSE(source_nonzero);
    (void)moved;
}

TEST_F(CryptoTest, RandomBytesVary)
{
    std::array<std::uint8_t, 32> a{};
    std::array<std::uint8_t, 32> b{};
    net::random_bytes(a);
    net::random_bytes(b);
    EXPECT_NE(a, b);
}

} // namespace
