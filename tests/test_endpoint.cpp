#include <array>
#include <gtest/gtest.h>
#include <net_lib/endpoint.hpp>
#include <string_view>

namespace
{

TEST(Endpoint, ParseIpv4)
{
    const auto endpoint = net::Endpoint::parse("192.168.1.10:40000");
    ASSERT_TRUE(endpoint.has_value());
    EXPECT_EQ(endpoint->family(), net::AddressFamily::ipv4);
    EXPECT_EQ(endpoint->port(), 40000);

    const auto bytes = endpoint->address_bytes();
    ASSERT_EQ(bytes.size(), 4u);
    EXPECT_EQ(bytes[0], 192);
    EXPECT_EQ(bytes[1], 168);
    EXPECT_EQ(bytes[2], 1);
    EXPECT_EQ(bytes[3], 10);
}

TEST(Endpoint, ParseIpv6)
{
    const auto endpoint = net::Endpoint::parse("[::1]:8080");
    ASSERT_TRUE(endpoint.has_value());
    EXPECT_EQ(endpoint->family(), net::AddressFamily::ipv6);
    EXPECT_EQ(endpoint->port(), 8080);
    EXPECT_EQ(endpoint->address_bytes().size(), 16u);

    const auto full = net::Endpoint::parse("[2001:db8::ff00:42:8329]:1");
    ASSERT_TRUE(full.has_value());
    EXPECT_EQ(full->family(), net::AddressFamily::ipv6);
}

TEST(Endpoint, ParseMalformedFails)
{
    const std::string_view cases[] = {
        "",
        "127.0.0.1",         // no port
        "127.0.0.1:",        // empty port
        "127.0.0.1:99999",   // port overflow
        "127.0.0.1:12ab",    // trailing garbage
        "999.0.0.1:80",      // bad octet
        "not an address:80", //
        "[::1:80",           // unbalanced bracket
        "[]:80",             // empty v6
        ":80",               // empty address
    };
    for (const auto text : cases)
    {
        const auto endpoint = net::Endpoint::parse(text);
        EXPECT_FALSE(endpoint.has_value()) << text;
        if (!endpoint.has_value())
        {
            EXPECT_EQ(endpoint.error().code, net::NetErrorCode::parse_failed);
        }
    }
}

TEST(Endpoint, FormatRoundTrip)
{
    const std::string_view cases[] = {"127.0.0.1:40000", "[::1]:8080", "10.0.0.1:1"};
    for (const auto text : cases)
    {
        const auto endpoint = net::Endpoint::parse(text);
        ASSERT_TRUE(endpoint.has_value());

        std::array<char, net::Endpoint::k_format_capacity> buffer{};
        const std::string_view formatted = endpoint->format(buffer);
        EXPECT_EQ(formatted, text);
    }
}

TEST(Endpoint, EqualityAndHash)
{
    const auto a = net::Endpoint::parse("127.0.0.1:1000").value();
    const auto a_again = net::Endpoint::parse("127.0.0.1:1000").value();
    const auto other_port = net::Endpoint::parse("127.0.0.1:1001").value();
    const auto other_host = net::Endpoint::parse("127.0.0.2:1000").value();

    EXPECT_EQ(a, a_again);
    EXPECT_EQ(a.hash(), a_again.hash());
    EXPECT_NE(a, other_port);
    EXPECT_NE(a, other_host);
    EXPECT_NE(a.hash(), other_port.hash());
    EXPECT_NE(a.hash(), other_host.hash());
}

TEST(Endpoint, DefaultIsAllZero)
{
    const net::Endpoint zero;
    EXPECT_EQ(zero.port(), 0);
    EXPECT_EQ(zero.family(), net::AddressFamily::ipv4);
}

} // namespace
