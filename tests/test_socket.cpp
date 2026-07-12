#include <array>
#include <cstdint>
#include <cstring>
#include <gtest/gtest.h>
#include <net_lib/socket.hpp>

namespace
{

auto loopback_any_port() -> net::Endpoint
{
    return net::Endpoint::parse("127.0.0.1:0").value();
}

TEST(UdpSocket, OpenResolvesEphemeralPort)
{
    auto socket = net::UdpSocket::open(loopback_any_port());
    ASSERT_TRUE(socket.has_value());
    EXPECT_TRUE(socket->is_open());
    EXPECT_NE(socket->local_endpoint().port(), 0);
}

TEST(UdpSocket, LoopbackSendRecv)
{
    auto sender = net::UdpSocket::open(loopback_any_port());
    auto receiver = net::UdpSocket::open(loopback_any_port());
    ASSERT_TRUE(sender.has_value());
    ASSERT_TRUE(receiver.has_value());

    const std::array<std::uint8_t, 5> payload{1, 2, 3, 4, 5};
    ASSERT_TRUE(sender->send_to(receiver->local_endpoint(), payload).has_value());

    // Non-blocking: poll until the kernel delivers (loopback is fast, but not
    // synchronous by contract).
    std::array<std::uint8_t, 64> buffer{};
    net::Endpoint from;
    std::size_t received = 0;
    for (int attempt = 0; attempt < 1000 && received == 0; ++attempt)
    {
        const auto result = receiver->recv_from(buffer, from);
        ASSERT_TRUE(result.has_value());
        received = *result;
    }
    ASSERT_EQ(received, payload.size());
    EXPECT_EQ(std::memcmp(buffer.data(), payload.data(), payload.size()), 0);
    EXPECT_EQ(from.port(), sender->local_endpoint().port());
}

TEST(UdpSocket, EmptyRecvReturnsZero)
{
    auto socket = net::UdpSocket::open(loopback_any_port());
    ASSERT_TRUE(socket.has_value());

    std::array<std::uint8_t, 64> buffer{};
    net::Endpoint from;
    const auto result = socket->recv_from(buffer, from);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, 0u); // EWOULDBLOCK -> nothing pending, not an error
}

TEST(UdpSocket, BindFailureCarriesErrno)
{
    auto first = net::UdpSocket::open(loopback_any_port());
    ASSERT_TRUE(first.has_value());

    // Binding a second socket to the same concrete port must fail with
    // EADDRINUSE in detail.
    const auto second = net::UdpSocket::open(first->local_endpoint());
    ASSERT_FALSE(second.has_value());
    EXPECT_EQ(second.error().code, net::NetErrorCode::socket_bind_failed);
    EXPECT_EQ(second.error().detail, EADDRINUSE);
}

TEST(UdpSocket, MoveTransfersOwnership)
{
    auto socket = net::UdpSocket::open(loopback_any_port());
    ASSERT_TRUE(socket.has_value());
    const std::uint16_t port = socket->local_endpoint().port();

    net::UdpSocket moved = std::move(*socket);
    EXPECT_TRUE(moved.is_open());
    EXPECT_FALSE(socket->is_open());
    EXPECT_EQ(moved.local_endpoint().port(), port);
}

TEST(UdpSocket, Ipv6DualStackOpens)
{
    auto socket = net::UdpSocket::open(net::Endpoint::parse("[::]:0").value());
    ASSERT_TRUE(socket.has_value());
    EXPECT_EQ(socket->local_endpoint().family(), net::AddressFamily::ipv6);
}

TEST(MonotonicSeconds, Advances)
{
    const double a = net::monotonic_seconds();
    const double b = net::monotonic_seconds();
    EXPECT_GE(b, a);
    EXPECT_GT(a, 0.0);
}

} // namespace
