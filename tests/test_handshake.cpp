#include <array>
#include <cstdint>
#include <gtest/gtest.h>
#include <net_lib/handshake.hpp>
#include <net_lib/network_simulator.hpp>
#include <vector>

namespace
{

class HandshakeTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        ASSERT_TRUE(net::crypto_init().has_value());
        m_initiator_keys = net::KeyPair::generate();
        m_responder_keys = net::KeyPair::generate();
    }

    net::KeyPair m_initiator_keys;
    net::KeyPair m_responder_keys;
    static constexpr std::uint64_t k_protocol = 0xABCD'1234'5678'9000ull;
};

// Traffic flows both ways under the derived keys: the definitive agreement
// check (i2r seal opens with responder recv; r2i seal opens with initiator
// recv).
void expect_keys_work(net::SessionKeys& initiator, net::SessionKeys& responder)
{
    const std::array<std::uint8_t, 5> message{1, 2, 3, 4, 5};
    const std::array<std::uint8_t, 3> aad{7, 8, 9};
    std::array<std::uint8_t, 5 + net::k_aead_overhead> sealed{};
    std::array<std::uint8_t, 5> opened{};

    (void)net::aead_seal(sealed, message, aad, 0, initiator.send_key);
    ASSERT_TRUE(net::aead_open(opened, sealed, aad, 0, responder.recv_key).has_value());
    EXPECT_EQ(opened, message);

    (void)net::aead_seal(sealed, message, aad, 0, responder.send_key);
    ASSERT_TRUE(net::aead_open(opened, sealed, aad, 0, initiator.recv_key).has_value());
    EXPECT_EQ(opened, message);
}

TEST_F(HandshakeTest, FullExchangeDerivesWorkingDirectionalKeys)
{
    std::array<std::uint8_t, net::HandshakeState::k_request_size> m1{};
    auto initiator = net::HandshakeState::initiate(m_initiator_keys, m_responder_keys.public_key,
                                                   k_protocol, 123.456, m1);
    ASSERT_TRUE(initiator.has_value());
    EXPECT_FALSE(initiator->complete());

    std::array<std::uint8_t, net::HandshakeState::k_response_size> m2{};
    auto responder = net::HandshakeState::respond(m_responder_keys, k_protocol, 200.0, m1, m2);
    ASSERT_TRUE(responder.has_value());
    EXPECT_TRUE(responder->complete());

    // Responder authenticated the initiator's static identity and read the
    // claimed timestamp.
    EXPECT_EQ(responder->remote_static_key(), m_initiator_keys.public_key);
    EXPECT_DOUBLE_EQ(responder->request_timestamp(), 123.456);

    ASSERT_TRUE(initiator->consume_response(m_initiator_keys, m2).has_value());
    EXPECT_TRUE(initiator->complete());

    net::SessionKeys initiator_session = initiator->take_session_keys();
    net::SessionKeys responder_session = responder->take_session_keys();
    expect_keys_work(initiator_session, responder_session);
}

TEST_F(HandshakeTest, RequestIsExactlyPaddedSize)
{
    std::array<std::uint8_t, net::HandshakeState::k_request_size> m1{};
    ASSERT_TRUE(net::HandshakeState::initiate(m_initiator_keys, m_responder_keys.public_key,
                                              k_protocol, 0.0, m1)
                    .has_value());
    EXPECT_EQ(net::HandshakeState::k_request_size, 1200u);
    EXPECT_EQ(net::HandshakeState::k_response_size, 49u);
}

TEST_F(HandshakeTest, WrongProtocolOrVersionRejected)
{
    std::array<std::uint8_t, net::HandshakeState::k_request_size> m1{};
    ASSERT_TRUE(net::HandshakeState::initiate(m_initiator_keys, m_responder_keys.public_key,
                                              k_protocol, 0.0, m1)
                    .has_value());
    std::array<std::uint8_t, net::HandshakeState::k_response_size> m2{};

    const auto wrong_protocol =
        net::HandshakeState::respond(m_responder_keys, k_protocol + 1, 0.0, m1, m2);
    ASSERT_FALSE(wrong_protocol.has_value());
    EXPECT_EQ(wrong_protocol.error().code, net::NetErrorCode::handshake_wrong_protocol);

    auto bad_version = m1;
    bad_version[1] = 0xFF;
    const auto rejected =
        net::HandshakeState::respond(m_responder_keys, k_protocol, 0.0, bad_version, m2);
    ASSERT_FALSE(rejected.has_value());
    EXPECT_EQ(rejected.error().code, net::NetErrorCode::handshake_wrong_protocol);
}

TEST_F(HandshakeTest, TamperedRequestRejected)
{
    std::array<std::uint8_t, net::HandshakeState::k_request_size> m1{};
    ASSERT_TRUE(net::HandshakeState::initiate(m_initiator_keys, m_responder_keys.public_key,
                                              k_protocol, 0.0, m1)
                    .has_value());
    std::array<std::uint8_t, net::HandshakeState::k_response_size> m2{};

    // Any bit flip in the meaningful region (past the version/protocol header,
    // which has its own dedicated rejection) must fail authentication.
    for (std::size_t offset = 11; offset < 115; offset += 7)
    {
        auto tampered = m1;
        tampered[offset] ^= 0x40;
        EXPECT_FALSE(net::HandshakeState::respond(m_responder_keys, k_protocol, 0.0, tampered, m2)
                         .has_value())
            << "offset " << offset;
    }
}

TEST_F(HandshakeTest, TruncatedMessagesRejected)
{
    std::array<std::uint8_t, net::HandshakeState::k_request_size> m1{};
    ASSERT_TRUE(net::HandshakeState::initiate(m_initiator_keys, m_responder_keys.public_key,
                                              k_protocol, 0.0, m1)
                    .has_value());
    std::array<std::uint8_t, net::HandshakeState::k_response_size> m2{};

    for (const std::size_t size : {0uz, 1uz, 114uz, 1199uz})
    {
        EXPECT_FALSE(net::HandshakeState::respond(m_responder_keys, k_protocol, 0.0,
                                                  net::ConstByteSpan{m1.data(), size}, m2)
                         .has_value())
            << size;
    }

    auto initiator = net::HandshakeState::initiate(m_initiator_keys, m_responder_keys.public_key,
                                                   k_protocol, 0.0, m1);
    ASSERT_TRUE(initiator.has_value());
    auto responder = net::HandshakeState::respond(m_responder_keys, k_protocol, 0.0, m1, m2);
    ASSERT_TRUE(responder.has_value());
    for (const std::size_t size : {0uz, 1uz, 33uz, 48uz})
    {
        EXPECT_FALSE(
            initiator->consume_response(m_initiator_keys, net::ConstByteSpan{m2.data(), size})
                .has_value())
            << size;
    }
    // The intact m2 still completes after all the failed attempts (hostile
    // input must not corrupt the pending state).
    EXPECT_TRUE(initiator->consume_response(m_initiator_keys, m2).has_value());
}

TEST_F(HandshakeTest, TamperedResponseRejected)
{
    std::array<std::uint8_t, net::HandshakeState::k_request_size> m1{};
    auto initiator = net::HandshakeState::initiate(m_initiator_keys, m_responder_keys.public_key,
                                                   k_protocol, 0.0, m1);
    ASSERT_TRUE(initiator.has_value());
    std::array<std::uint8_t, net::HandshakeState::k_response_size> m2{};
    ASSERT_TRUE(
        net::HandshakeState::respond(m_responder_keys, k_protocol, 0.0, m1, m2).has_value());

    for (std::size_t offset = 1; offset < m2.size(); offset += 3)
    {
        auto tampered = m2;
        tampered[offset] ^= 0x01;
        EXPECT_FALSE(initiator->consume_response(m_initiator_keys, tampered).has_value())
            << "offset " << offset;
    }
    EXPECT_TRUE(initiator->consume_response(m_initiator_keys, m2).has_value());
}

TEST_F(HandshakeTest, WrongResponderKeyRejected)
{
    // Initiator dials a key that is not the responder's: the responder cannot
    // open box{static} (es differs) and must reject.
    const net::KeyPair somebody_else = net::KeyPair::generate();
    std::array<std::uint8_t, net::HandshakeState::k_request_size> m1{};
    ASSERT_TRUE(net::HandshakeState::initiate(m_initiator_keys, somebody_else.public_key,
                                              k_protocol, 0.0, m1)
                    .has_value());

    std::array<std::uint8_t, net::HandshakeState::k_response_size> m2{};
    const auto responder = net::HandshakeState::respond(m_responder_keys, k_protocol, 0.0, m1, m2);
    ASSERT_FALSE(responder.has_value());
    EXPECT_EQ(responder.error().code, net::NetErrorCode::handshake_malformed);
}

TEST_F(HandshakeTest, RetransmittedRequestYieldsIndependentlyValidResponses)
{
    // The transport's pending table caches m2 bytes for byte-identical
    // resends; this pins the underlying property that ANY response generated
    // for the same m1 completes the initiator.
    std::array<std::uint8_t, net::HandshakeState::k_request_size> m1{};
    auto initiator = net::HandshakeState::initiate(m_initiator_keys, m_responder_keys.public_key,
                                                   k_protocol, 0.0, m1);
    ASSERT_TRUE(initiator.has_value());

    std::array<std::uint8_t, net::HandshakeState::k_response_size> m2_first{};
    std::array<std::uint8_t, net::HandshakeState::k_response_size> m2_second{};
    auto responder_first =
        net::HandshakeState::respond(m_responder_keys, k_protocol, 0.0, m1, m2_first);
    auto responder_second =
        net::HandshakeState::respond(m_responder_keys, k_protocol, 0.0, m1, m2_second);
    ASSERT_TRUE(responder_first.has_value());
    ASSERT_TRUE(responder_second.has_value());

    // Consume the SECOND response (as if the first was lost).
    ASSERT_TRUE(initiator->consume_response(m_initiator_keys, m2_second).has_value());
    net::SessionKeys initiator_session = initiator->take_session_keys();
    net::SessionKeys responder_session = responder_second->take_session_keys();
    expect_keys_work(initiator_session, responder_session);
}

TEST_F(HandshakeTest, CompletesOverLossySimulator)
{
    // 30% loss both ways; initiator retransmits m1 every 0.5s (the transport's
    // retry policy). Deterministic per seed.
    std::vector<std::uint8_t> backing(4u << 20);
    net::Arena arena{backing};
    net::NetworkSimulator sim{arena, {.loss_percent = 30.0f, .seed = 11, .capacity = 64}};

    const auto initiator_addr = net::Endpoint::parse("10.0.0.1:1000").value();
    const auto responder_addr = net::Endpoint::parse("10.0.0.2:2000").value();

    std::array<std::uint8_t, net::HandshakeState::k_request_size> m1{};
    auto initiator = net::HandshakeState::initiate(m_initiator_keys, m_responder_keys.public_key,
                                                   k_protocol, 0.0, m1);
    ASSERT_TRUE(initiator.has_value());

    std::optional<net::HandshakeState> responder;
    std::array<std::uint8_t, net::k_max_datagram_size> buffer{};
    net::Endpoint from;
    net::Endpoint to;

    bool done = false;
    double last_send = -1.0;
    for (double now = 0.0; now < 60.0 && !done; now += 0.1)
    {
        if (now - last_send >= 0.5) // initiator retry policy
        {
            sim.submit(initiator_addr, responder_addr, m1, now);
            last_send = now;
        }

        std::size_t size = 0;
        while ((size = sim.poll(from, to, buffer, now)) != 0)
        {
            if (to == responder_addr)
            {
                std::array<std::uint8_t, net::HandshakeState::k_response_size> m2{};
                auto result = net::HandshakeState::respond(
                    m_responder_keys, k_protocol, now, net::ConstByteSpan{buffer.data(), size}, m2);
                if (result.has_value())
                {
                    responder.emplace(std::move(*result));
                    sim.submit(responder_addr, initiator_addr, m2, now);
                }
            }
            else if (!initiator->complete())
            {
                done = initiator
                           ->consume_response(m_initiator_keys,
                                              net::ConstByteSpan{buffer.data(), size})
                           .has_value();
            }
        }
    }

    ASSERT_TRUE(done);
    ASSERT_TRUE(responder.has_value());
    net::SessionKeys initiator_session = initiator->take_session_keys();
    net::SessionKeys responder_session = responder->take_session_keys();
    expect_keys_work(initiator_session, responder_session);
}

} // namespace
