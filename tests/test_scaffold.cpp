#include <gtest/gtest.h>
#include <net_lib/net_lib.hpp>
#include <type_traits>

namespace
{

// NetError must stay register-friendly: 8 bytes, trivially copyable, so
// std::expected<T, NetError> is cheap to return by value everywhere.
static_assert(sizeof(net::NetError) == 8);
static_assert(std::is_trivially_copyable_v<net::NetError>);
static_assert(alignof(net::NetError) == 4);

// PeerHandle is dod::Entity: trivially copyable opaque token.
static_assert(std::is_trivially_copyable_v<net::PeerHandle>);

TEST(Scaffold, CryptoInitSucceeds)
{
    const auto result = net::crypto_init();
    ASSERT_TRUE(result.has_value());

    // Idempotent: safe to call again.
    const auto again = net::crypto_init();
    EXPECT_TRUE(again.has_value());
}

TEST(Scaffold, ErrorToStringCoversCodes)
{
    EXPECT_EQ(net::to_string(net::NetErrorCode::decrypt_failed), "decrypt_failed");
    EXPECT_EQ(net::to_string(net::NetErrorCode::send_queue_full), "send_queue_full");
    EXPECT_EQ(net::to_string(net::NetErrorCode::peer_table_full), "peer_table_full");
}

TEST(Scaffold, MakeErrorCarriesDetail)
{
    const net::NetResult<int> result = net::make_error(net::NetErrorCode::socket_send_failed, 90);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, net::NetErrorCode::socket_send_failed);
    EXPECT_EQ(result.error().detail, 90);
}

TEST(Scaffold, InvalidPeerHandle)
{
    constexpr net::PeerHandle handle = net::PeerHandle::null();
    EXPECT_FALSE(handle.valid());
}

} // namespace
