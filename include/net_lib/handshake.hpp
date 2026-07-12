#pragma once

#include <array>
#include <cstdint>
#include <net_lib/crypto.hpp>
#include <net_lib/error.hpp>
#include <net_lib/types.hpp>

namespace net
{

// Noise-IK-shaped 2-message handshake built from libsodium primitives
// (X25519 DH, BLAKE2b transcript/KDF chaining, ChaCha20-Poly1305 boxes).
// "IK-shaped": follows the IK pattern's DH sequence (es, ss / ee, se) and
// hash-chaining discipline, but is NOT wire-compatible with the Noise spec.
//
// The initiator knows the responder's static public key up front (lobby /
// server list). Both sides get mutual authentication and forward secrecy
// from the ephemerals; the final split derives DIRECTIONAL session keys, so
// both crypto-sequence spaces start at 0 without nonce reuse.
//
//   m1 ConnectionRequest (padded to exactly 1200 bytes — amplification < 1):
//     prefix u8 | version u16 | protocol_id u64 | e.pub 32
//     | box{initiator static pub} 48 | box{timestamp} 24 | zero pad
//   m2 ConnectionResponse (49 bytes):
//     prefix u8 | re.pub 32 | box{} 16
//
// Foundation-cut caveats (documented risks, mitigated in M2): a garbage m1
// costs the responder one X25519 DH before rejection (cookies later), and the
// timestamp is client-claimed (connect tokens later).
//
// Sans-I/O and fixed-size: produces/consumes byte spans, never sockets; lives
// in the pending table / peer components without allocation.
class HandshakeState
{
  public:
    static constexpr std::size_t k_request_size = 1200;
    static constexpr std::size_t k_response_size = 1 + k_key_size + k_aead_overhead;

    // Initiator side: writes exactly k_request_size bytes into out_request.
    [[nodiscard]] static auto initiate(const KeyPair& local_static, const PublicKey& remote_static,
                                       std::uint64_t protocol_id, double now, ByteSpan out_request)
        -> NetResult<HandshakeState>;

    // Responder side: consumes m1 and writes exactly k_response_size bytes of
    // m2. On success the responder is complete (session keys derived). Every
    // failure is a value: wrong version/protocol -> handshake_wrong_protocol,
    // anything else hostile -> handshake_malformed.
    [[nodiscard]] static auto respond(const KeyPair& local_static, std::uint64_t protocol_id,
                                      double now, ConstByteSpan request, ByteSpan out_response)
        -> NetResult<HandshakeState>;

    // Initiator side: consumes m2 and completes. Needs the same local static
    // pair that initiated (the IK `se` DH uses the static secret).
    [[nodiscard]] auto consume_response(const KeyPair& local_static, ConstByteSpan response)
        -> NetResult<void>;

    [[nodiscard]] auto complete() const -> bool { return m_complete; }

    // Move-out; call exactly once, after complete().
    [[nodiscard]] auto take_session_keys() -> SessionKeys;

    // The authenticated remote identity (responder: the initiator's static
    // key learned from m1; initiator: the key it dialed).
    [[nodiscard]] auto remote_static_key() const -> const PublicKey& { return m_remote_static; }

    // Responder only: the initiator-claimed send time from m1.
    [[nodiscard]] auto request_timestamp() const -> double { return m_timestamp; }

  private:
    std::array<std::uint8_t, 32> m_chain{}; // ck
    std::array<std::uint8_t, 32> m_hash{};  // transcript h
    SecretKey m_ephemeral_secret;           // initiator: kept until m2 arrives
    PublicKey m_remote_static;
    SessionKeys m_session;
    double m_timestamp = 0.0;
    bool m_complete = false;
    bool m_initiator = false;
};

} // namespace net
