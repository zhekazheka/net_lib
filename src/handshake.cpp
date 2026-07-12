#include <bit>
#include <cstring>
#include <net_lib/assert.hpp>
#include <net_lib/handshake.hpp>
#include <net_lib/wire.hpp>
#include <sodium.h>

namespace net
{

namespace
{

// Wire layout offsets inside m1.
constexpr std::size_t k_m1_header_size = 1 + 2 + 8;                  // prefix, version, protocol
constexpr std::size_t k_m1_ephemeral_offset = k_m1_header_size;      // 11
constexpr std::size_t k_m1_box1_offset = k_m1_ephemeral_offset + 32; // 43: box{static pub}
constexpr std::size_t k_m1_box1_size = k_key_size + k_aead_overhead; // 48
constexpr std::size_t k_m1_box2_offset = k_m1_box1_offset + k_m1_box1_size; // 91: box{timestamp}
constexpr std::size_t k_m1_box2_size = 8 + k_aead_overhead;                 // 24
static_assert(k_m1_box2_offset + k_m1_box2_size == 115); // meaningful m1 content; rest is padding

constexpr std::size_t k_m2_ephemeral_offset = 1;
constexpr std::size_t k_m2_box_offset = k_m2_ephemeral_offset + 32; // 33: box{}

using Hash32 = std::array<std::uint8_t, 32>;

void blake2b(Hash32& out, ConstByteSpan a, ConstByteSpan b = {}, ConstByteSpan c = {})
{
    crypto_generichash_state state;
    crypto_generichash_init(&state, nullptr, 0, out.size());
    crypto_generichash_update(&state, a.data(), a.size());
    if (!b.empty())
    {
        crypto_generichash_update(&state, b.data(), b.size());
    }
    if (!c.empty())
    {
        crypto_generichash_update(&state, c.data(), c.size());
    }
    crypto_generichash_final(&state, out.data(), out.size());
}

void mix_hash(Hash32& h, ConstByteSpan data)
{
    blake2b(h, h, data);
}

// HKDF-shaped two-output expansion keyed by the chain.
void kdf2(const Hash32& chain, ConstByteSpan ikm, Hash32& out1, Hash32& out2)
{
    Hash32 temp;
    crypto_generichash(temp.data(), temp.size(), ikm.data(), ikm.size(), chain.data(),
                       chain.size());
    const std::uint8_t one = 1;
    const std::uint8_t two = 2;
    blake2b(out1, temp, {&one, 1});
    blake2b(out2, temp, {&two, 1});
    sodium_memzero(temp.data(), temp.size());
}

// mix_key: advances ck and yields a one-shot box key.
void mix_key(Hash32& chain, ConstByteSpan dh_result, Hash32& out_key)
{
    kdf2(chain, dh_result, chain, out_key);
}

[[nodiscard]] auto dh(const SecretKey& secret, const PublicKey& remote, Hash32& out) -> bool
{
    // crypto_scalarmult rejects low-order results (all-zero shared secret).
    return crypto_scalarmult(out.data(), secret.bytes().data(), remote.bytes.data()) == 0;
}

// One-shot handshake box: key used exactly once, so a zero nonce is safe;
// the transcript hash authenticates everything preceding the box.
auto box_seal(ByteSpan out, ConstByteSpan plaintext, const Hash32& key, const Hash32& aad)
    -> std::size_t
{
    std::uint8_t nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES] = {};
    unsigned long long length = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(out.data(), &length, plaintext.data(),
                                              plaintext.size(), aad.data(), aad.size(), nullptr,
                                              nonce, key.data());
    return static_cast<std::size_t>(length);
}

[[nodiscard]] auto box_open(ByteSpan out, ConstByteSpan ciphertext, const Hash32& key,
                            const Hash32& aad) -> bool
{
    std::uint8_t nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES] = {};
    unsigned long long length = 0;
    return crypto_aead_chacha20poly1305_ietf_decrypt(
               out.data(), &length, nullptr, ciphertext.data(), ciphertext.size(), aad.data(),
               aad.size(), nonce, key.data()) == 0;
}

void init_transcript(Hash32& chain, Hash32& hash, std::uint64_t protocol_id,
                     const PublicKey& responder_static)
{
    constexpr char k_protocol_name[] = "netlib-ik-v1";
    crypto_generichash(chain.data(), chain.size(),
                       reinterpret_cast<const std::uint8_t*>(k_protocol_name),
                       sizeof(k_protocol_name) - 1, nullptr, 0);
    std::uint8_t id_bytes[8];
    std::memcpy(id_bytes, &protocol_id, 8);
    blake2b(hash, chain, {id_bytes, 8}, responder_static.bytes);
}

void copy_key(SecretKey& dst, const Hash32& src)
{
    std::memcpy(dst.bytes().data(), src.data(), src.size());
}

} // namespace

auto HandshakeState::initiate(const KeyPair& local_static, const PublicKey& remote_static,
                              std::uint64_t protocol_id, double now, ByteSpan out_request)
    -> NetResult<HandshakeState>
{
    NET_ASSERT(out_request.size() >= k_request_size, "initiate: output buffer too small");

    HandshakeState state;
    state.m_initiator = true;
    state.m_remote_static = remote_static;
    init_transcript(state.m_chain, state.m_hash, protocol_id, remote_static);

    // Header.
    std::memset(out_request.data(), 0, k_request_size);
    out_request[0] = static_cast<std::uint8_t>(PacketType::connection_request);
    const std::uint16_t version = k_protocol_version;
    std::memcpy(out_request.data() + 1, &version, 2);
    std::memcpy(out_request.data() + 3, &protocol_id, 8);

    // e
    const KeyPair ephemeral = KeyPair::generate();
    std::memcpy(out_request.data() + k_m1_ephemeral_offset, ephemeral.public_key.bytes.data(),
                k_key_size);
    mix_hash(state.m_hash, ephemeral.public_key.bytes);

    // es -> box{initiator static pub}
    Hash32 shared;
    Hash32 key;
    if (!dh(ephemeral.secret_key, remote_static, shared))
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    mix_key(state.m_chain, shared, key);
    (void)box_seal(out_request.subspan(k_m1_box1_offset, k_m1_box1_size),
                   local_static.public_key.bytes, key, state.m_hash);
    mix_hash(state.m_hash, out_request.subspan(k_m1_box1_offset, k_m1_box1_size));

    // ss -> box{timestamp}
    if (!dh(local_static.secret_key, remote_static, shared))
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    mix_key(state.m_chain, shared, key);
    const auto timestamp = std::bit_cast<std::uint64_t>(now);
    std::uint8_t timestamp_bytes[8];
    std::memcpy(timestamp_bytes, &timestamp, 8);
    (void)box_seal(out_request.subspan(k_m1_box2_offset, k_m1_box2_size), {timestamp_bytes, 8}, key,
                   state.m_hash);
    mix_hash(state.m_hash, out_request.subspan(k_m1_box2_offset, k_m1_box2_size));

    // Keep the ephemeral secret for m2 (ee DH).
    std::memcpy(state.m_ephemeral_secret.bytes().data(), ephemeral.secret_key.bytes().data(),
                k_key_size);

    sodium_memzero(shared.data(), shared.size());
    sodium_memzero(key.data(), key.size());
    return state;
}

auto HandshakeState::respond(const KeyPair& local_static, std::uint64_t protocol_id, double now,
                             ConstByteSpan request, ByteSpan out_response)
    -> NetResult<HandshakeState>
{
    (void)now;
    NET_ASSERT(out_response.size() >= k_response_size, "respond: output buffer too small");

    if (request.size() != k_request_size ||
        request[0] != static_cast<std::uint8_t>(PacketType::connection_request))
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    std::uint16_t version = 0;
    std::uint64_t request_protocol = 0;
    std::memcpy(&version, request.data() + 1, 2);
    std::memcpy(&request_protocol, request.data() + 3, 8);
    if (version != k_protocol_version || request_protocol != protocol_id)
    {
        return make_error(NetErrorCode::handshake_wrong_protocol);
    }

    HandshakeState state;
    init_transcript(state.m_chain, state.m_hash, protocol_id, local_static.public_key);

    PublicKey initiator_ephemeral;
    std::memcpy(initiator_ephemeral.bytes.data(), request.data() + k_m1_ephemeral_offset,
                k_key_size);
    mix_hash(state.m_hash, initiator_ephemeral.bytes);

    // es -> open box{initiator static pub}
    Hash32 shared;
    Hash32 key;
    if (!dh(local_static.secret_key, initiator_ephemeral, shared))
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    mix_key(state.m_chain, shared, key);
    if (!box_open(state.m_remote_static.bytes, request.subspan(k_m1_box1_offset, k_m1_box1_size),
                  key, state.m_hash))
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    mix_hash(state.m_hash, request.subspan(k_m1_box1_offset, k_m1_box1_size));

    // ss -> open box{timestamp}
    if (!dh(local_static.secret_key, state.m_remote_static, shared))
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    mix_key(state.m_chain, shared, key);
    std::uint8_t timestamp_bytes[8];
    if (!box_open({timestamp_bytes, 8}, request.subspan(k_m1_box2_offset, k_m1_box2_size), key,
                  state.m_hash))
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    mix_hash(state.m_hash, request.subspan(k_m1_box2_offset, k_m1_box2_size));
    std::uint64_t timestamp = 0;
    std::memcpy(&timestamp, timestamp_bytes, 8);
    state.m_timestamp = std::bit_cast<double>(timestamp);

    // ── m2: re, ee, se ──
    out_response[0] = static_cast<std::uint8_t>(PacketType::connection_response);
    const KeyPair responder_ephemeral = KeyPair::generate();
    std::memcpy(out_response.data() + k_m2_ephemeral_offset,
                responder_ephemeral.public_key.bytes.data(), k_key_size);
    mix_hash(state.m_hash, responder_ephemeral.public_key.bytes);

    if (!dh(responder_ephemeral.secret_key, initiator_ephemeral, shared)) // ee
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    mix_key(state.m_chain, shared, key);
    if (!dh(responder_ephemeral.secret_key, state.m_remote_static, shared)) // se
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    mix_key(state.m_chain, shared, key);
    (void)box_seal(out_response.subspan(k_m2_box_offset, k_aead_overhead), {}, key, state.m_hash);
    mix_hash(state.m_hash, out_response.subspan(k_m2_box_offset, k_aead_overhead));

    // Split: initiator-to-responder and responder-to-initiator keys.
    Hash32 key_i2r;
    Hash32 key_r2i;
    kdf2(state.m_chain, {}, key_i2r, key_r2i);
    copy_key(state.m_session.recv_key, key_i2r);
    copy_key(state.m_session.send_key, key_r2i);
    state.m_complete = true;

    sodium_memzero(shared.data(), shared.size());
    sodium_memzero(key.data(), key.size());
    sodium_memzero(key_i2r.data(), key_i2r.size());
    sodium_memzero(key_r2i.data(), key_r2i.size());
    return state;
}

auto HandshakeState::consume_response(const KeyPair& local_static, ConstByteSpan response)
    -> NetResult<void>
{
    NET_ASSERT(m_initiator, "consume_response: not the initiating side");
    if (m_complete)
    {
        return make_error(NetErrorCode::already_connected);
    }
    if (response.size() != k_response_size ||
        response[0] != static_cast<std::uint8_t>(PacketType::connection_response))
    {
        return make_error(NetErrorCode::handshake_malformed);
    }

    // Work on copies: a hostile m2 must not corrupt the state (the real one
    // may still arrive later).
    Hash32 chain = m_chain;
    Hash32 hash = m_hash;

    PublicKey responder_ephemeral;
    std::memcpy(responder_ephemeral.bytes.data(), response.data() + k_m2_ephemeral_offset,
                k_key_size);
    mix_hash(hash, responder_ephemeral.bytes);

    Hash32 shared;
    Hash32 key;
    if (!dh(m_ephemeral_secret, responder_ephemeral, shared)) // ee
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    mix_key(chain, shared, key);
    if (!dh(local_static.secret_key, responder_ephemeral, shared)) // se
    {
        return make_error(NetErrorCode::handshake_malformed);
    }
    mix_key(chain, shared, key);

    std::array<std::uint8_t, 0> empty{};
    if (!box_open(empty, response.subspan(k_m2_box_offset, k_aead_overhead), key, hash))
    {
        return make_error(NetErrorCode::handshake_malformed);
    }

    Hash32 key_i2r;
    Hash32 key_r2i;
    kdf2(chain, {}, key_i2r, key_r2i);
    copy_key(m_session.send_key, key_i2r);
    copy_key(m_session.recv_key, key_r2i);
    m_complete = true;

    sodium_memzero(shared.data(), shared.size());
    sodium_memzero(key.data(), key.size());
    sodium_memzero(key_i2r.data(), key_i2r.size());
    sodium_memzero(key_r2i.data(), key_r2i.size());
    return {};
}

auto HandshakeState::take_session_keys() -> SessionKeys
{
    NET_ASSERT(m_complete, "take_session_keys: handshake not complete");
    return std::move(m_session);
}

} // namespace net
